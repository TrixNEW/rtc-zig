//! Incoming side of an association: TSN tracking for SACKs, fragment
//! reassembly by TSN (DATA) or by message and FSN (I-DATA, RFC 8260),
//! per-stream ordering, and FORWARD-TSN handling. Memory held
//! for undelivered data is bounded by the advertised receive window, with a
//! small overcommit for the chunk that lets delivery progress.

const std = @import("std");
const chunk = @import("chunk.zig");
const Allocator = std.mem.Allocator;

const before = chunk.before;
const atOrBefore = chunk.atOrBefore;

/// Largest TSN distance accepted ahead of the cumulative ack point.
const max_tsn_window = 1 << 16;
const max_ranges = 128;
const max_duplicates = 16;
/// I-DATA messages under reassembly at once. A sender has one in progress
/// per stream and direction; loss can leave a few more open.
const partial_limit = 256;
/// Hard cap on partial messages, for those the next TSN starts. A sender
/// limited by our window has far fewer; more ends the association.
const max_partials = 1024;
/// Out-of-order fragments held for one I-DATA message. More are dropped
/// unacknowledged and come back once the gap before them fills; the cap
/// keeps each insertion cheap.
const pieces_per_partial = 256;
/// Roughly what an undelivered message costs beyond its payload: its ready
/// entry and the association's event slot.
pub const message_overhead = 64;
/// A partial I-DATA message's map entry, buffer, and allocator overhead.
const partial_overhead = 192;

const Range = struct { start: u32, end: u32 };

const Fragment = struct {
    tsn: u32,
    stream: u16,
    mid: u32,
    fsn: u32 = 0,
    ppid: u32,
    flags: chunk.DataFlags,
    data: []u8,

    fn chunkData(f: Fragment) chunk.Data {
        return .{ .flags = f.flags, .tsn = f.tsn, .stream = f.stream, .mid = f.mid, .fsn = f.fsn, .ppid = f.ppid, .payload = f.data };
    }
};

const Pending = struct {
    mid: u32,
    ppid: u32,
    data: []u8,
};

const Stream = struct {
    /// SSN of the next ordered message, or its MID with I-DATA.
    next_mid: u32 = 0,
    /// Complete ordered messages waiting for an earlier one, in order.
    pending: std.ArrayList(Pending) = .empty,
};

/// An I-DATA message being reassembled: fragments below `next_fsn` are
/// joined, later ones wait in `later`, sorted by FSN.
const Partial = struct {
    ppid: u32 = 0,
    joined: std.ArrayList(u8) = .empty,
    next_fsn: u32 = 0,
    end_fsn: ?u32 = null,
    later: std.ArrayList(Piece) = .empty,

    const Key = struct { stream: u16, unordered: bool, mid: u32 };
    const Piece = struct { fsn: u32, data: []u8 };
};

pub const Delivery = struct {
    stream: u16,
    ppid: u32,
    data: []const u8,
};

pub const Outcome = enum {
    accepted,
    duplicate,
    dropped,
    /// Malformed in a way that ends the association.
    invalid,
};

pub const Receiver = struct {
    allocator: Allocator,
    /// I-DATA was negotiated: messages carry 32-bit MIDs and FSNs.
    interleaving: bool,
    /// Streams the peer may use; FORWARD-TSN entries beyond are ignored.
    stream_limit: u16 = std.math.maxInt(u16),
    cumulative_tsn: u32,
    ranges: std.ArrayList(Range) = .empty,
    duplicates: [max_duplicates]u32 = undefined,
    duplicate_count: u8 = 0,
    fragments: std.ArrayList(Fragment) = .empty,
    streams: std.array_hash_map.Auto(u16, Stream) = .empty,
    /// Bytes held in fragments and pending messages.
    held: usize = 0,
    limit: usize,
    /// Ordered messages waiting for an earlier SSN, across all streams.
    pending_count: usize = 0,
    /// Window in the last SACK, to tell when an update is worth sending.
    advertised: u32,

    /// Messages ready for the application, stored back to back.
    ready: std.ArrayList(Ready) = .empty,
    ready_bytes: std.ArrayList(u8) = .empty,
    ready_head: usize = 0,

    /// Streams under a deferred incoming reset (RFC 6525 section 5.2.2), and
    /// chunks for them beyond the sender's last TSN, replayed after the reset.
    deferred_last_tsn: ?u32 = null,
    deferred_streams: std.ArrayList(u16) = .empty,
    deferred_chunks: std.ArrayList(Fragment) = .empty,

    /// A message whose fragments are arriving in TSN order with nothing
    /// missing, joined in one reused buffer instead of a copy per fragment.
    assembly: std.ArrayList(u8) = .empty,
    assembling: ?Assembly = null,

    partials: std.AutoArrayHashMapUnmanaged(Partial.Key, Partial) = .empty,
    /// A finished partial message's buffer, reused by the next so steady
    /// traffic does not reallocate; not counted in `held`.
    spare: std.ArrayList(u8) = .empty,
    /// Out-of-order I-DATA fragments held across all partial messages.
    pieces: usize = 0,

    const Ready = struct { stream: u16, ppid: u32, offset: usize, len: usize };

    const Assembly = struct {
        stream: u16,
        mid: u32,
        ppid: u32,
        unordered: bool,
        last_tsn: u32,
    };

    pub fn init(allocator: Allocator, peer_initial_tsn: u32, limit: usize, interleaving: bool) Receiver {
        return .{
            .allocator = allocator,
            .interleaving = interleaving,
            .cumulative_tsn = peer_initial_tsn -% 1,
            .limit = limit,
            .advertised = @intCast(@min(limit, std.math.maxInt(u32))),
        };
    }

    /// Bound on stored fragments, pending messages, and deferred chunks, whose
    /// insertion is linear; within the window a peer could otherwise send tens
    /// of thousands of one-byte pieces.
    fn countLimit(r: *const Receiver) usize {
        return @max(64, r.limit / 256);
    }

    /// Ceiling on held and undelivered bytes, past the window, for the chunks
    /// taken regardless of it.
    fn hardLimit(r: *const Receiver) usize {
        return r.limit + r.limit / 4 + 2048;
    }

    pub fn deinit(r: *Receiver) void {
        for (r.fragments.items) |f| r.allocator.free(f.data);
        r.fragments.deinit(r.allocator);
        for (r.deferred_chunks.items) |f| r.allocator.free(f.data);
        r.deferred_chunks.deinit(r.allocator);
        r.deferred_streams.deinit(r.allocator);
        for (r.streams.values()) |*st| {
            for (st.pending.items) |p| r.allocator.free(p.data);
            st.pending.deinit(r.allocator);
        }
        r.streams.deinit(r.allocator);
        r.ranges.deinit(r.allocator);
        r.ready.deinit(r.allocator);
        r.ready_bytes.deinit(r.allocator);
        r.assembly.deinit(r.allocator);
        for (r.partials.values()) |*partial| r.freePartial(partial);
        r.partials.deinit(r.allocator);
        r.spare.deinit(r.allocator);
    }

    fn freePartial(r: *Receiver, partial: *Partial) void {
        r.held -= partial.joined.items.len;
        if (r.spare.capacity == 0) {
            r.spare = partial.joined;
            r.spare.clearRetainingCapacity();
        } else {
            partial.joined.deinit(r.allocator);
        }
        for (partial.later.items) |piece| {
            r.held -= piece.data.len;
            r.allocator.free(piece.data);
        }
        r.pieces -= partial.later.items.len;
        partial.later.deinit(r.allocator);
    }

    /// Message sequence comparisons: 16-bit SSNs for DATA, 32-bit MIDs for I-DATA.
    fn seqBefore(r: *const Receiver, a: u32, b: u32) bool {
        if (r.interleaving) return before(a, b);
        return before(@as(u16, @truncate(a)), @as(u16, @truncate(b)));
    }

    fn seqNext(r: *const Receiver, a: u32) u32 {
        if (r.interleaving) return a +% 1;
        return @as(u16, @truncate(a)) +% 1;
    }

    /// Bytes charged against the window. Undelivered messages cost a fixed
    /// overhead each, so tiny messages cannot pile up by the million.
    fn used(r: *const Receiver) usize {
        const entries = r.ready.items.len + r.pieces;
        return r.held + r.ready_bytes.items.len + entries * message_overhead + r.partials.count() * partial_overhead;
    }

    /// Advertised receive window.
    pub fn window(r: *const Receiver) u32 {
        return @intCast(@min(r.limit -| r.used(), std.math.maxInt(u32)));
    }

    pub fn hasGaps(r: *const Receiver) bool {
        return r.ranges.items.len > 0;
    }

    pub fn pollDelivery(r: *Receiver) ?Delivery {
        if (r.ready_head == r.ready.items.len) {
            r.releaseDelivered();
            return null;
        }
        const entry = r.ready.items[r.ready_head];
        r.ready_head += 1;
        return .{ .stream = entry.stream, .ppid = entry.ppid, .data = r.ready_bytes.items[entry.offset..][0..entry.len] };
    }

    /// A slow reader may never empty the queue. Reclaim in batches so
    /// moving the remaining messages costs at most three times the drain.
    pub fn releaseDelivered(r: *Receiver) void {
        if (r.ready_head == 0) return;
        if (r.ready_head == r.ready.items.len) {
            r.ready.clearRetainingCapacity();
            r.ready_bytes.clearRetainingCapacity();
        } else {
            const bytes = r.ready.items[r.ready_head].offset;
            const drained = bytes + r.ready_head * message_overhead;
            if (drained < (r.ready_bytes.items.len + r.ready.items.len * message_overhead) / 4) return;
            r.ready.replaceRangeAssumeCapacity(0, r.ready_head, &.{});
            r.ready_bytes.replaceRangeAssumeCapacity(0, bytes, &.{});
            for (r.ready.items) |*entry| entry.offset -= bytes;
        }
        r.ready_head = 0;
    }

    /// Whether the receive window has grown enough to notify a blocked peer.
    pub fn windowUpdateDue(r: *const Receiver, mtu: usize) bool {
        const open = r.window();
        if (open <= r.advertised) return false;
        return open - r.advertised >= @min(r.limit / 2, 4 * mtu);
    }

    fn deliver(r: *Receiver, stream: u16, ppid: u32, parts: []const []const u8) Allocator.Error!void {
        var len: usize = 0;
        for (parts) |p| len += p.len;
        try r.ready.ensureUnusedCapacity(r.allocator, 1);
        try r.ready_bytes.ensureUnusedCapacity(r.allocator, len);
        const offset = r.ready_bytes.items.len;
        for (parts) |p| r.ready_bytes.appendSliceAssumeCapacity(p);
        r.ready.appendAssumeCapacity(.{ .stream = stream, .ppid = ppid, .offset = offset, .len = len });
    }

    fn recordDuplicate(r: *Receiver, tsn: u32) void {
        if (r.duplicate_count < max_duplicates) {
            r.duplicates[r.duplicate_count] = tsn;
            r.duplicate_count += 1;
        }
    }

    fn seen(r: *const Receiver, tsn: u32) bool {
        if (atOrBefore(tsn, r.cumulative_tsn)) return true;
        for (r.ranges.items) |range| {
            if (atOrBefore(range.start, tsn) and atOrBefore(tsn, range.end)) return true;
        }
        return false;
    }

    /// Records `tsn` as received. Fails when tracking it would exceed the gap limit.
    fn record(r: *Receiver, tsn: u32) error{ OutOfMemory, Full }!void {
        var index: usize = 0;
        while (index < r.ranges.items.len and before(r.ranges.items[index].end, tsn)) index += 1;

        const extends_previous = index > 0 and r.ranges.items[index - 1].end +% 1 == tsn;
        const extends_next = index < r.ranges.items.len and r.ranges.items[index].start == tsn +% 1;
        if (extends_previous and extends_next) {
            r.ranges.items[index - 1].end = r.ranges.items[index].end;
            _ = r.ranges.orderedRemove(index);
        } else if (extends_previous) {
            r.ranges.items[index - 1].end = tsn;
        } else if (extends_next) {
            r.ranges.items[index].start = tsn;
        } else {
            if (r.ranges.items.len == max_ranges) return error.Full;
            try r.ranges.insert(r.allocator, index, .{ .start = tsn, .end = tsn });
        }
        r.advance();
    }

    fn advance(r: *Receiver) void {
        while (r.ranges.items.len > 0 and r.ranges.items[0].start == r.cumulative_tsn +% 1) {
            r.cumulative_tsn = r.ranges.items[0].end;
            _ = r.ranges.orderedRemove(0);
        }
    }

    pub fn receive(r: *Receiver, data: chunk.Data) Allocator.Error!Outcome {
        const tsn = data.tsn;
        if (r.seen(tsn)) {
            r.recordDuplicate(tsn);
            return .duplicate;
        }
        if (tsn -% r.cumulative_tsn > max_tsn_window) return .dropped;
        // When the window is exhausted, only the chunk that advances the
        // cumulative ack is taken, so delivery can always make progress.
        if (r.window() < data.payload.len) {
            if (tsn != r.cumulative_tsn +% 1) return .dropped;
            if (r.used() + data.payload.len > r.hardLimit()) return .dropped;
        }
        // Checked before the TSN is recorded: once acknowledged, data must not be dropped.
        if (!r.hasRoomFor(data)) return .dropped;

        r.record(tsn) catch |err| switch (err) {
            error.Full => return .dropped,
            error.OutOfMemory => return error.OutOfMemory,
        };

        if (r.isDeferred(data.stream, tsn)) {
            const copy = try r.allocator.dupe(u8, data.payload);
            errdefer r.allocator.free(copy);
            try r.deferred_chunks.append(r.allocator, .{
                .tsn = tsn,
                .stream = data.stream,
                .mid = data.mid,
                .fsn = data.fsn,
                .ppid = data.ppid,
                .flags = data.flags,
                .data = copy,
            });
            r.held += copy.len;
            return .accepted;
        }
        return r.process(data);
    }

    /// Acknowledges a chunk without keeping its data, for DATA on a stream
    /// that was never negotiated (RFC 9260 section 6.5).
    pub fn discard(r: *Receiver, tsn: u32) Allocator.Error!Outcome {
        if (r.seen(tsn)) {
            r.recordDuplicate(tsn);
            return .duplicate;
        }
        if (tsn -% r.cumulative_tsn > max_tsn_window) return .dropped;
        r.record(tsn) catch |err| switch (err) {
            error.Full => return .dropped,
            error.OutOfMemory => return error.OutOfMemory,
        };
        return .accepted;
    }

    fn hasRoomFor(r: *const Receiver, data: chunk.Data) bool {
        const limit = r.countLimit();
        if (r.isDeferred(data.stream, data.tsn)) return r.deferred_chunks.items.len < limit;
        // Any ordered chunk may end up pending, fragmented ones included;
        // only the next SSN, which can always be delivered, gets past a full count.
        if (!data.flags.unordered and r.pending_count >= limit) {
            const next_mid = if (r.streams.getPtr(data.stream)) |st| st.next_mid else 0;
            if (data.mid != next_mid) return false;
        }
        if (data.flags.begin and data.flags.end) return true;
        if (r.interleaving) {
            const key: Partial.Key = .{ .stream = data.stream, .unordered = data.flags.unordered, .mid = data.mid };
            if (r.partials.getPtr(key)) |partial| {
                if (data.fsn == partial.next_fsn) return true;
                return r.pieces < limit and partial.later.items.len < pieces_per_partial;
            }
            // The next TSN may always start a message, so a stalled sender
            // can finish; `max_partials` still bounds how many.
            if (data.flags.begin and data.tsn == r.cumulative_tsn +% 1) return true;
            return r.partials.count() < partial_limit and r.pieces < limit;
        }
        if (r.assembling) |a| {
            if (data.tsn == a.last_tsn +% 1 and !data.flags.begin and data.stream == a.stream) return true;
        }
        return r.fragments.items.len < limit;
    }

    fn isDeferred(r: *const Receiver, stream: u16, tsn: u32) bool {
        const last = r.deferred_last_tsn orelse return false;
        if (!before(last, tsn)) return false;
        if (r.deferred_streams.items.len == 0) return true;
        return std.mem.indexOfScalar(u16, r.deferred_streams.items, stream) != null;
    }

    fn process(r: *Receiver, data: chunk.Data) Allocator.Error!Outcome {
        if (data.flags.begin and data.flags.end) {
            if (data.flags.unordered) {
                try r.deliver(data.stream, data.ppid, &.{data.payload});
            } else {
                try r.ordered(data.stream, data.mid, data.ppid, &.{data.payload});
            }
            return .accepted;
        }
        if (r.interleaving) return r.processFragment(data);

        if (try r.assemble(data)) return .accepted;

        const copy = try r.allocator.dupe(u8, data.payload);
        errdefer r.allocator.free(copy);
        var index: usize = 0;
        while (index < r.fragments.items.len and before(r.fragments.items[index].tsn, data.tsn)) index += 1;
        try r.fragments.insert(r.allocator, index, .{
            .tsn = data.tsn,
            .stream = data.stream,
            .mid = data.mid,
            .ppid = data.ppid,
            .flags = data.flags,
            .data = copy,
        });
        r.held += copy.len;
        try r.reassemble(index);
        return .accepted;
    }

    /// Appends to a partial message. Only the bytes count against the window,
    /// so the buffer's spare capacity can add up to as much again in memory.
    fn join(r: *Receiver, partial: *Partial, bytes: []const u8) Allocator.Error!void {
        try partial.joined.appendSlice(r.allocator, bytes);
        r.held += bytes.len;
    }

    /// Adds an I-DATA fragment to its message, found by stream, U bit, and
    /// MID rather than by TSN (RFC 8260 section 2.2.3).
    fn processFragment(r: *Receiver, data: chunk.Data) Allocator.Error!Outcome {
        const key: Partial.Key = .{ .stream = data.stream, .unordered = data.flags.unordered, .mid = data.mid };
        if (r.partials.count() >= max_partials and !r.partials.contains(key)) return .invalid;
        const entry = try r.partials.getOrPut(r.allocator, key);
        if (!entry.found_existing) {
            entry.value_ptr.* = .{ .joined = r.spare };
            r.spare = .empty;
        }
        const partial = entry.value_ptr;

        // Fragments must agree on where the message ends.
        if (data.flags.end) {
            if (partial.end_fsn) |end| if (end != data.fsn) return .invalid;
            if (data.fsn < partial.next_fsn) return .invalid;
            if (partial.later.items.len > 0 and partial.later.items[partial.later.items.len - 1].fsn > data.fsn) return .invalid;
            partial.end_fsn = data.fsn;
        } else if (partial.end_fsn) |end| if (data.fsn >= end) return .invalid;

        if (data.fsn < partial.next_fsn) return .accepted;
        if (data.fsn == partial.next_fsn) {
            if (data.flags.begin) partial.ppid = data.ppid;
            try r.join(partial, data.payload);
            partial.next_fsn += 1;
            var run: usize = 0;
            defer {
                for (partial.later.items[0..run]) |piece| {
                    r.held -= piece.data.len;
                    r.allocator.free(piece.data);
                }
                partial.later.replaceRangeAssumeCapacity(0, run, &.{});
                r.pieces -= run;
            }
            while (run < partial.later.items.len and partial.later.items[run].fsn == partial.next_fsn) : (run += 1) {
                try r.join(partial, partial.later.items[run].data);
                partial.next_fsn += 1;
            }
        } else {
            const index = std.sort.lowerBound(Partial.Piece, partial.later.items, data.fsn, struct {
                fn order(fsn: u32, piece: Partial.Piece) std.math.Order {
                    return std.math.order(fsn, piece.fsn);
                }
            }.order);
            if (index < partial.later.items.len and partial.later.items[index].fsn == data.fsn) return .accepted;
            const copy = try r.allocator.dupe(u8, data.payload);
            errdefer r.allocator.free(copy);
            try partial.later.insert(r.allocator, index, .{ .fsn = data.fsn, .data = copy });
            r.held += copy.len;
            r.pieces += 1;
        }

        const end = partial.end_fsn orelse return .accepted;
        if (partial.next_fsn != end +% 1) return .accepted;
        var done = r.partials.fetchSwapRemove(key).?.value;
        defer r.freePartial(&done);
        if (key.unordered) {
            try r.deliver(key.stream, done.ppid, &.{done.joined.items});
        } else {
            try r.ordered(key.stream, key.mid, done.ppid, &.{done.joined.items});
        }
        return .accepted;
    }

    /// Takes a fragment into the in-order assembly when it continues or starts
    /// one. Returns false when the general fragment store must handle it.
    fn assemble(r: *Receiver, data: chunk.Data) Allocator.Error!bool {
        if (r.assembling) |*a| {
            const continues = data.tsn == a.last_tsn +% 1 and !data.flags.begin and data.stream == a.stream and
                data.flags.unordered == a.unordered and (a.unordered or data.mid == a.mid);
            if (!continues) {
                try r.spillAssembly();
                return false;
            }
            try r.assembly.appendSlice(r.allocator, data.payload);
            r.held += data.payload.len;
            a.last_tsn = data.tsn;
            if (data.flags.end) try r.finishAssembly();
            return true;
        }

        // Everything up to this TSN is in and nothing beyond it, so no stored
        // fragment can belong to this message.
        const in_order = data.tsn == r.cumulative_tsn and r.ranges.items.len == 0 and r.fragments.items.len == 0;
        if (!data.flags.begin or !in_order) return false;
        r.assembly.clearRetainingCapacity();
        try r.assembly.appendSlice(r.allocator, data.payload);
        r.held += data.payload.len;
        r.assembling = .{
            .stream = data.stream,
            .mid = data.mid,
            .ppid = data.ppid,
            .unordered = data.flags.unordered,
            .last_tsn = data.tsn,
        };
        return true;
    }

    fn finishAssembly(r: *Receiver) Allocator.Error!void {
        const a = r.assembling.?;
        r.assembling = null;
        r.held -= r.assembly.items.len;
        if (a.unordered) {
            try r.deliver(a.stream, a.ppid, &.{r.assembly.items});
        } else {
            try r.ordered(a.stream, a.mid, a.ppid, &.{r.assembly.items});
        }
        r.assembly.clearRetainingCapacity();
    }

    /// Moves a partial assembly into the fragment store as one fragment that
    /// begins the message and ends at its last TSN, so later pieces still link up.
    fn spillAssembly(r: *Receiver) Allocator.Error!void {
        const a = r.assembling orelse return;
        const copy = try r.allocator.dupe(u8, r.assembly.items);
        errdefer r.allocator.free(copy);
        var index: usize = 0;
        while (index < r.fragments.items.len and before(r.fragments.items[index].tsn, a.last_tsn)) index += 1;
        try r.fragments.insert(r.allocator, index, .{
            .tsn = a.last_tsn,
            .stream = a.stream,
            .mid = a.mid,
            .ppid = a.ppid,
            .flags = .{ .begin = true, .unordered = a.unordered },
            .data = copy,
        });
        r.assembling = null;
        r.assembly.clearRetainingCapacity();
    }

    fn reassemble(r: *Receiver, index: usize) Allocator.Error!void {
        const items = r.fragments.items;
        const f = items[index];

        var first = index;
        while (!items[first].flags.begin) {
            if (first == 0) return;
            const prev = items[first - 1];
            if (prev.tsn +% 1 != items[first].tsn or !sameMessage(prev, f)) return;
            first -= 1;
        }
        var last = index;
        while (!items[last].flags.end) {
            if (last + 1 == items.len) return;
            const next = items[last + 1];
            if (items[last].tsn +% 1 != next.tsn or !sameMessage(next, f)) return;
            last += 1;
        }

        var parts_buffer: [64][]const u8 = undefined;
        const count = last - first + 1;
        var assembled: ?[]u8 = null;
        defer if (assembled) |a| r.allocator.free(a);
        const parts: []const []const u8 = if (count <= parts_buffer.len) blk: {
            for (items[first .. last + 1], 0..) |p, i| parts_buffer[i] = p.data;
            break :blk parts_buffer[0..count];
        } else blk: {
            var len: usize = 0;
            for (items[first .. last + 1]) |p| len += p.data.len;
            const joined = try r.allocator.alloc(u8, len);
            assembled = joined;
            var at: usize = 0;
            for (items[first .. last + 1]) |p| {
                @memcpy(joined[at..][0..p.data.len], p.data);
                at += p.data.len;
            }
            parts_buffer[0] = joined;
            break :blk parts_buffer[0..1];
        };

        if (f.flags.unordered) {
            try r.deliver(f.stream, items[first].ppid, parts);
        } else {
            try r.ordered(f.stream, f.mid, items[first].ppid, parts);
        }
        r.removeFragments(first, last + 1);
    }

    fn sameMessage(a: Fragment, b: Fragment) bool {
        return a.stream == b.stream and a.flags.unordered == b.flags.unordered and
            (a.flags.unordered or a.mid == b.mid);
    }

    fn removeFragments(r: *Receiver, start: usize, end: usize) void {
        for (r.fragments.items[start..end]) |p| {
            r.held -= p.data.len;
            r.allocator.free(p.data);
        }
        r.fragments.replaceRangeAssumeCapacity(start, end - start, &.{});
    }

    fn ordered(r: *Receiver, id: u16, mid: u32, ppid: u32, parts: []const []const u8) Allocator.Error!void {
        const entry = try r.streams.getOrPut(r.allocator, id);
        if (!entry.found_existing) entry.value_ptr.* = .{};
        const st = entry.value_ptr;

        if (mid == st.next_mid) {
            try r.deliver(id, ppid, parts);
            st.next_mid = r.seqNext(st.next_mid);
            return r.flushPending(id, st);
        }
        // Behind the expected one: a message skipped by FORWARD-TSN.
        if (r.seqBefore(mid, st.next_mid)) return;

        var len: usize = 0;
        for (parts) |p| len += p.len;
        const copy = try r.allocator.alloc(u8, len);
        errdefer r.allocator.free(copy);
        var at: usize = 0;
        for (parts) |p| {
            @memcpy(copy[at..][0..p.len], p);
            at += p.len;
        }
        var index: usize = 0;
        while (index < st.pending.items.len and r.seqBefore(st.pending.items[index].mid, mid)) index += 1;
        if (index < st.pending.items.len and st.pending.items[index].mid == mid) {
            r.allocator.free(copy);
            return;
        }
        try st.pending.insert(r.allocator, index, .{ .mid = mid, .ppid = ppid, .data = copy });
        r.held += len;
        r.pending_count += 1;
    }

    fn flushPending(r: *Receiver, id: u16, st: *Stream) Allocator.Error!void {
        var count: usize = 0;
        defer r.removePending(st, count);
        for (st.pending.items) |p| {
            if (p.mid != st.next_mid) break;
            try r.deliver(id, p.ppid, &.{p.data});
            st.next_mid = r.seqNext(st.next_mid);
            count += 1;
        }
    }

    fn removePending(r: *Receiver, st: *Stream, count: usize) void {
        for (st.pending.items[0..count]) |p| {
            r.held -= p.data.len;
            r.allocator.free(p.data);
        }
        st.pending.replaceRangeAssumeCapacity(0, count, &.{});
        r.pending_count -= count;
    }

    /// Applies FORWARD-TSN (RFC 3758 section 3.6) or I-FORWARD-TSN (RFC 8260
    /// section 2.3.1).
    pub fn forward(r: *Receiver, f: *const chunk.ForwardTsn) Allocator.Error!void {
        const new_cum = f.new_cumulative_tsn;
        if (!before(r.cumulative_tsn, new_cum)) return;
        if (new_cum -% r.cumulative_tsn > max_tsn_window) return;

        while (r.ranges.items.len > 0 and atOrBefore(r.ranges.items[0].start, new_cum)) {
            if (before(new_cum, r.ranges.items[0].end)) {
                r.ranges.items[0].start = new_cum +% 1;
                break;
            }
            _ = r.ranges.orderedRemove(0);
        }
        r.cumulative_tsn = new_cum;
        r.advance();

        var end: usize = 0;
        while (end < r.fragments.items.len and atOrBefore(r.fragments.items[end].tsn, new_cum)) end += 1;
        r.removeFragments(0, end);
        if (r.assembling) |a| if (atOrBefore(a.last_tsn, new_cum)) {
            r.held -= r.assembly.items.len;
            r.assembly.clearRetainingCapacity();
            r.assembling = null;
        };

        for (0..f.count()) |i| {
            const e = f.entry(i);
            if (e.stream >= r.stream_limit) continue;
            if (r.interleaving) r.dropPartials(e);
            if (e.unordered) continue;
            const st = r.streams.getPtr(e.stream) orelse {
                const entry = try r.streams.getOrPut(r.allocator, e.stream);
                entry.value_ptr.* = .{ .next_mid = r.seqNext(e.mid) };
                continue;
            };
            if (r.seqBefore(e.mid, st.next_mid)) continue;
            // Complete messages up to the skipped one are still delivered, in order.
            var count: usize = 0;
            for (st.pending.items) |p| {
                if (r.seqBefore(e.mid, p.mid)) break;
                r.deliver(e.stream, p.ppid, &.{p.data}) catch |err| {
                    r.removePending(st, count);
                    return err;
                };
                count += 1;
            }
            r.removePending(st, count);
            st.next_mid = r.seqNext(e.mid);
            try r.flushPending(e.stream, st);
        }
        try r.completeDeferred();
    }

    /// Discards the partial messages an I-FORWARD-TSN entry skips: those on
    /// its stream and direction up to its MID.
    fn dropPartials(r: *Receiver, e: chunk.ForwardTsn.Entry) void {
        var i: usize = 0;
        while (i < r.partials.count()) {
            const key = r.partials.keys()[i];
            if (key.stream == e.stream and key.unordered == e.unordered and !before(e.mid, key.mid)) {
                r.freePartial(&r.partials.values()[i]);
                r.partials.swapRemoveAt(i);
                continue;
            }
            i += 1;
        }
    }

    /// Starts an incoming stream reset once every TSN up to `last_tsn` has
    /// arrived. Returns true if it was applied immediately.
    pub fn requestReset(r: *Receiver, last_tsn: u32, streams: []const u16) Allocator.Error!bool {
        if (atOrBefore(last_tsn, r.cumulative_tsn)) {
            r.applyReset(streams);
            return true;
        }
        if (r.deferred_last_tsn == null) {
            r.deferred_streams.clearRetainingCapacity();
            try r.deferred_streams.appendSlice(r.allocator, streams);
            r.deferred_last_tsn = last_tsn;
        }
        return false;
    }

    pub fn deferredResetDone(r: *const Receiver) bool {
        return r.deferred_last_tsn == null;
    }

    /// Called after the cumulative TSN moves to finish a deferred reset.
    pub fn completeDeferred(r: *Receiver) Allocator.Error!void {
        const last = r.deferred_last_tsn orelse return;
        if (before(r.cumulative_tsn, last)) return;
        r.deferred_last_tsn = null;
        r.applyReset(r.deferred_streams.items);

        const replay = try r.deferred_chunks.toOwnedSlice(r.allocator);
        defer r.allocator.free(replay);
        std.mem.sort(Fragment, replay, {}, struct {
            fn lessThan(_: void, a: Fragment, b: Fragment) bool {
                return before(a.tsn, b.tsn);
            }
        }.lessThan);
        for (replay, 0..) |f, i| {
            errdefer for (replay[i + 1 ..]) |rest| {
                r.held -= rest.data.len;
                r.allocator.free(rest.data);
            };
            defer r.allocator.free(f.data);
            r.held -= f.data.len;
            // These passed the checks once already; one that now fails to
            // fit its message is dropped rather than ending the association late.
            _ = try r.process(f.chunkData());
        }
    }

    fn applyReset(r: *Receiver, streams: []const u16) void {
        if (streams.len == 0) {
            for (r.streams.values()) |*st| r.clearStream(st);
        } else for (streams) |id| {
            if (r.streams.getPtr(id)) |st| r.clearStream(st);
        }
        // Both MID counters restart with the stream (RFC 8260 section 2.3.2).
        var i: usize = 0;
        while (i < r.partials.count()) {
            const id = r.partials.keys()[i].stream;
            if (streams.len == 0 or std.mem.indexOfScalar(u16, streams, id) != null) {
                r.freePartial(&r.partials.values()[i]);
                r.partials.swapRemoveAt(i);
                continue;
            }
            i += 1;
        }
    }

    fn clearStream(r: *Receiver, st: *Stream) void {
        r.removePending(st, st.pending.items.len);
        st.next_mid = 0;
    }

    /// Writes a SACK chunk and clears the duplicate list.
    pub fn writeSack(r: *Receiver, w: *chunk.Writer) bool {
        var gaps: usize = 0;
        for (r.ranges.items) |range| {
            if (range.end -% r.cumulative_tsn > std.math.maxInt(u16)) break;
            gaps += 1;
        }
        const room = (w.remaining() -| 16) / 4;
        gaps = @min(gaps, room);
        const dups = @min(r.duplicate_count, room - gaps);

        const value = w.chunk(.sack, 0, 12 + (gaps + dups) * 4) orelse return false;
        r.advertised = r.window();
        std.mem.writeInt(u32, value[0..4], r.cumulative_tsn, .big);
        std.mem.writeInt(u32, value[4..8], r.advertised, .big);
        std.mem.writeInt(u16, value[8..10], @intCast(gaps), .big);
        std.mem.writeInt(u16, value[10..12], @intCast(dups), .big);
        for (r.ranges.items[0..gaps], 0..) |range, i| {
            std.mem.writeInt(u16, value[12 + i * 4 ..][0..2], @intCast(range.start -% r.cumulative_tsn), .big);
            std.mem.writeInt(u16, value[14 + i * 4 ..][0..2], @intCast(range.end -% r.cumulative_tsn), .big);
        }
        for (r.duplicates[0..dups], 0..) |tsn, i| {
            std.mem.writeInt(u32, value[12 + (gaps + i) * 4 ..][0..4], tsn, .big);
        }
        r.duplicate_count = 0;
        return true;
    }
};

const testing = std.testing;

fn dataChunk(tsn: u32, ssn: u16, flags: chunk.DataFlags, payload: []const u8) chunk.Data {
    return .{ .flags = flags, .tsn = tsn, .stream = 1, .mid = ssn, .ppid = 53, .payload = payload };
}

const whole: chunk.DataFlags = .{ .begin = true, .end = true };

test "orders messages and reports gaps across TSN wraparound" {
    var r = Receiver.init(testing.allocator, 0xFFFF_FFFE, 1 << 20, false);
    defer r.deinit();

    try testing.expectEqual(Outcome.accepted, try r.receive(dataChunk(0xFFFF_FFFF, 1, whole, "b")));
    try testing.expect(r.pollDelivery() == null);
    try testing.expect(r.hasGaps());
    try testing.expectEqual(Outcome.accepted, try r.receive(dataChunk(0xFFFF_FFFE, 0, whole, "a")));
    try testing.expectEqual(@as(u32, 0xFFFF_FFFF), r.cumulative_tsn);
    try testing.expectEqualStrings("a", r.pollDelivery().?.data);
    try testing.expectEqualStrings("b", r.pollDelivery().?.data);
    try testing.expect(r.pollDelivery() == null);

    try testing.expectEqual(Outcome.duplicate, try r.receive(dataChunk(0xFFFF_FFFE, 0, whole, "a")));
    try testing.expectEqual(Outcome.accepted, try r.receive(dataChunk(2, 3, whole, "d")));
    var buffer: [128]u8 = undefined;
    var w: chunk.Writer = .init(&buffer, .{ .source_port = 1, .destination_port = 1, .verification_tag = 1 });
    try testing.expect(r.writeSack(&w));
    var it: chunk.Iterator = .{ .bytes = w.finish()[chunk.common_header_len..] };
    const sack = try chunk.Sack.parse((try it.next()).?);
    try testing.expectEqual(@as(u32, 0xFFFF_FFFF), sack.cumulative_tsn);
    try testing.expectEqual(@as(usize, 1), sack.gapCount());
    try testing.expectEqual(chunk.GapBlock{ .start = 3, .end = 3 }, sack.gap(0));
    try testing.expectEqual(@as(u16, 1), sack.duplicates);
}

test "reassembles fragments out of order" {
    var r = Receiver.init(testing.allocator, 10, 1 << 20, false);
    defer r.deinit();
    _ = try r.receive(dataChunk(12, 0, .{ .end = true }, "lo"));
    _ = try r.receive(dataChunk(10, 0, .{ .begin = true }, "he"));
    try testing.expect(r.pollDelivery() == null);
    _ = try r.receive(dataChunk(11, 0, .{}, "l"));
    try testing.expectEqualStrings("hello", r.pollDelivery().?.data);
    try testing.expectEqual(@as(usize, 0), r.held);
}

test "forward TSN skips abandoned messages" {
    var r = Receiver.init(testing.allocator, 100, 1 << 20, false);
    defer r.deinit();
    _ = try r.receive(dataChunk(100, 0, .{ .begin = true }, "partial"));
    _ = try r.receive(dataChunk(102, 2, whole, "third"));
    try testing.expect(r.pollDelivery() == null);

    var value: [8]u8 = undefined;
    std.mem.writeInt(u32, value[0..4], 101, .big);
    std.mem.writeInt(u16, value[4..6], 1, .big);
    std.mem.writeInt(u16, value[6..8], 1, .big);
    const forward = try chunk.ForwardTsn.parse(.{ .type = .forward_tsn, .flags = 0, .value = &value });
    try r.forward(&forward);

    try testing.expectEqual(@as(u32, 102), r.cumulative_tsn);
    try testing.expectEqualStrings("third", r.pollDelivery().?.data);
    try testing.expectEqual(@as(usize, 0), r.held);
}

test "drops data beyond the receive window" {
    var r = Receiver.init(testing.allocator, 1, 4, false);
    defer r.deinit();
    try testing.expectEqual(Outcome.dropped, try r.receive(dataChunk(3, 2, whole, "toolarge")));
    try testing.expectEqual(Outcome.accepted, try r.receive(dataChunk(1, 0, whole, "next in line")));
    try testing.expectEqual(Outcome.dropped, try r.receive(dataChunk(1 + max_tsn_window + 1, 0, whole, "x")));
}

test "deferred reset replays data for the new stream" {
    var r = Receiver.init(testing.allocator, 1, 1 << 20, false);
    defer r.deinit();
    _ = try r.receive(dataChunk(1, 0, whole, "old0"));
    try testing.expect(!try r.requestReset(2, &.{1}));
    _ = try r.receive(dataChunk(3, 0, whole, "new0"));
    _ = try r.receive(dataChunk(2, 1, whole, "old1"));
    try r.completeDeferred();
    try testing.expectEqualStrings("old0", r.pollDelivery().?.data);
    try testing.expectEqualStrings("old1", r.pollDelivery().?.data);
    try testing.expectEqualStrings("new0", r.pollDelivery().?.data);
}

test "in-order fragments assemble without per-fragment copies" {
    var r = Receiver.init(testing.allocator, 50, 1 << 20, false);
    defer r.deinit();
    _ = try r.receive(dataChunk(50, 0, .{ .begin = true }, "ab"));
    _ = try r.receive(dataChunk(51, 0, .{}, "cd"));
    try testing.expectEqual(@as(usize, 0), r.fragments.items.len);
    _ = try r.receive(dataChunk(52, 0, .{ .end = true }, "ef"));
    try testing.expectEqualStrings("abcdef", r.pollDelivery().?.data);
    try testing.expectEqual(@as(usize, 0), r.held);
}

test "an interrupted assembly still completes after a gap" {
    var r = Receiver.init(testing.allocator, 50, 1 << 20, false);
    defer r.deinit();
    _ = try r.receive(dataChunk(50, 0, .{ .begin = true }, "ab"));
    _ = try r.receive(dataChunk(51, 0, .{}, "cd"));
    _ = try r.receive(dataChunk(53, 0, .{ .end = true }, "gh"));
    try testing.expect(r.pollDelivery() == null);
    _ = try r.receive(dataChunk(52, 0, .{}, "ef"));
    try testing.expectEqualStrings("abcdefgh", r.pollDelivery().?.data);
    try testing.expectEqual(@as(usize, 0), r.held);
}

test "a peer ignoring the window cannot grow memory past the hard limit" {
    var r = Receiver.init(testing.allocator, 1, 4096, false);
    defer r.deinit();
    var payload: [1000]u8 = undefined;
    @memset(&payload, 'x');
    var tsn: u32 = 1;
    while (tsn < 2000) : (tsn += 1) _ = try r.receive(dataChunk(tsn, 0, .{}, &payload));
    try testing.expect(r.held <= r.hardLimit());

    var s = Receiver.init(testing.allocator, 1, 4096, false);
    defer s.deinit();
    tsn = 1;
    while (tsn < 2000) : (tsn += 1) _ = try s.receive(dataChunk(tsn, @intCast(tsn), whole, &payload));
    try testing.expect(s.held <= s.hardLimit());
    try testing.expect(s.pending_count <= s.countLimit());
}

test "tiny fragments within the window stay bounded in count" {
    var r = Receiver.init(testing.allocator, 1, 1 << 20, false);
    defer r.deinit();
    var tsn: u32 = 3;
    while (tsn < 60_000) : (tsn += 1) _ = try r.receive(dataChunk(tsn, 0, .{}, "m"));
    try testing.expect(r.fragments.items.len <= r.countLimit());

    var s = Receiver.init(testing.allocator, 1, 1 << 20, false);
    defer s.deinit();
    tsn = 60_000;
    while (tsn > 2) : (tsn -= 1) _ = try s.receive(dataChunk(tsn, @intCast(tsn % 65536), whole, "z"));
    try testing.expect(s.pending_count <= s.countLimit());
}

test "a large message completes once a slow application drains" {
    const limit = 1 << 20;
    var r = Receiver.init(testing.allocator, 1, limit, false);
    defer r.deinit();
    var filler: [1024]u8 = undefined;
    @memset(&filler, 'f');
    var tsn: u32 = 1;
    var ssn: u16 = 0;
    while (r.window() > 0) : ({
        tsn += 1;
        ssn += 1;
    }) try testing.expectEqual(Outcome.accepted, try r.receive(dataChunk(tsn, ssn, whole, &filler)));

    var fragment: [1148]u8 = undefined;
    @memset(&fragment, 'm');
    const count = 384 * 1024 / fragment.len + 1;
    var sent: usize = 0;
    var drained = false;
    var rounds: usize = 0;
    while (sent < count) : (rounds += 1) {
        try testing.expect(rounds < 10 * count);
        const flags: chunk.DataFlags = .{ .begin = sent == 0, .end = sent == count - 1 };
        switch (try r.receive(dataChunk(tsn, ssn, flags, &fragment))) {
            .accepted => {
                tsn += 1;
                sent += 1;
            },
            .dropped => {
                try testing.expect(!drained);
                while (r.pollDelivery()) |_| {}
                drained = true;
            },
            .duplicate, .invalid => unreachable,
        }
    }
    var last: ?Delivery = null;
    while (r.pollDelivery()) |d| last = d;
    try testing.expectEqual(count * fragment.len, last.?.data.len);
    try testing.expect(drained);
}

test "undelivered tiny messages are charged an overhead each" {
    const limit = 64 * 1024;
    var r = Receiver.init(testing.allocator, 1, limit, false);
    defer r.deinit();
    var tsn: u32 = 1;
    var accepted: usize = 0;
    while (tsn < 100_000) : (tsn += 1) {
        if (try r.receive(dataChunk(tsn, 0, .{ .begin = true, .end = true, .unordered = true }, "x")) == .accepted) accepted += 1;
    }
    try testing.expect(accepted <= r.hardLimit() / message_overhead);
    try testing.expect(r.ready.items.len == accepted);
}

test "fragmented ordered messages cannot get past the pending count" {
    var r = Receiver.init(testing.allocator, 1, 1 << 20, false);
    defer r.deinit();
    var tsn: u32 = 1;
    var ssn: u16 = 1;
    while (ssn < 20_000) : (ssn += 1) {
        _ = try r.receive(dataChunk(tsn, ssn, .{ .begin = true }, "a"));
        _ = try r.receive(dataChunk(tsn + 1, ssn, .{ .end = true }, "b"));
        tsn += 2;
    }
    try testing.expect(r.pending_count <= r.countLimit());
    _ = try r.receive(dataChunk(tsn, 0, whole, "zero"));
    try testing.expectEqualStrings("zero", r.pollDelivery().?.data);
}

/// Recounts every byte the receiver holds, which must match `held`.
fn expectHeldMatches(r: *const Receiver) !void {
    var total: usize = 0;
    for (r.fragments.items) |f| total += f.data.len;
    for (r.deferred_chunks.items) |f| total += f.data.len;
    for (r.streams.values()) |st| for (st.pending.items) |p| {
        total += p.data.len;
    };
    if (r.assembling != null) total += r.assembly.items.len;
    var pieces: usize = 0;
    for (r.partials.values()) |partial| {
        total += partial.joined.items.len;
        for (partial.later.items) |piece| total += piece.data.len;
        pieces += partial.later.items.len;
    }
    try testing.expectEqual(total, r.held);
    try testing.expectEqual(pieces, r.pieces);
    try testing.expect(r.partials.count() <= partial_limit);
    try testing.expect(r.pieces <= r.countLimit());
    try testing.expect(r.used() <= r.hardLimit() + 2048);
}

test "random I-DATA and DATA traffic keeps the receiver's accounting exact" {
    var prng = std.Random.DefaultPrng.init(0x1da7a);
    const random = prng.random();
    var payload: [1200]u8 = undefined;
    for ([_]bool{ true, false }) |interleaving| {
        for (0..40) |_| {
            var r = Receiver.init(testing.allocator, random.int(u32), 64 * 1024, interleaving);
            defer r.deinit();
            for (0..3000) |_| {
                switch (random.uintLessThan(u8, 20)) {
                    0 => {
                        var value: [12]u8 = undefined;
                        std.mem.writeInt(u32, value[0..4], r.cumulative_tsn +% random.uintLessThan(u32, 40), .big);
                        std.mem.writeInt(u16, value[4..6], random.uintLessThan(u16, 3), .big);
                        if (interleaving) {
                            std.mem.writeInt(u16, value[6..8], random.uintLessThan(u16, 2), .big);
                            std.mem.writeInt(u32, value[8..12], random.uintLessThan(u32, 8), .big);
                        }
                        const kind: chunk.Type = if (interleaving) .iforward_tsn else .forward_tsn;
                        const f = try chunk.ForwardTsn.parse(.{ .type = kind, .flags = 0, .value = value[0..if (interleaving) 12 else 8] });
                        try r.forward(&f);
                    },
                    1 => while (r.pollDelivery()) |_| {},
                    2 => _ = try r.requestReset(r.cumulative_tsn +% random.uintLessThan(u32, 4), &.{random.uintLessThan(u16, 3)}),
                    else => {
                        const flags: chunk.DataFlags = @bitCast(@as(u8, random.int(u4)));
                        const len = 1 + random.uintLessThan(usize, payload.len);
                        random.bytes(payload[0..len]);
                        const data: chunk.Data = .{
                            .flags = flags,
                            .tsn = r.cumulative_tsn +% 1 +% random.uintLessThan(u32, 24),
                            .stream = random.uintLessThan(u16, 3),
                            .mid = random.uintLessThan(u32, 8),
                            .fsn = if (flags.begin) 0 else 1 + random.uintLessThan(u32, 6),
                            .ppid = 53,
                            .payload = payload[0..len],
                        };
                        if (try r.receive(data) == .invalid) {
                            try testing.expect(interleaving);
                            break;
                        }
                    },
                }
                try r.completeDeferred();
                try expectHeldMatches(&r);
            }
        }
    }
}

test "I-DATA pieces and partial messages stay capped even at the next TSN" {
    var r = Receiver.init(testing.allocator, 1, 1 << 20, true);
    defer r.deinit();
    // Descending FSNs of one message, never its first fragment, at consecutive TSNs.
    var tsn: u32 = 1;
    var fsn: u32 = 5000;
    while (fsn > 1) : (fsn -= 1) {
        const data: chunk.Data = .{ .flags = .{}, .tsn = tsn, .stream = 1, .mid = 0, .fsn = fsn, .ppid = 0, .payload = "x" };
        if (try r.receive(data) == .accepted) tsn += 1;
    }
    try testing.expect(r.pieces <= pieces_per_partial);

    var s = Receiver.init(testing.allocator, 1, 1 << 20, true);
    defer s.deinit();
    var mid: u32 = 0;
    const outcome = while (mid < 4 * max_partials) : (mid += 1) {
        const data: chunk.Data = .{ .flags = .{ .begin = true, .unordered = true }, .tsn = 1 + mid, .stream = 1, .mid = mid, .ppid = 53, .payload = "x" };
        const result = try s.receive(data);
        if (result != .accepted) break result;
    } else Outcome.accepted;
    try testing.expectEqual(Outcome.invalid, outcome);
    try testing.expect(s.partials.count() <= max_partials);
}
