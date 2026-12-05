//! Outgoing side of an association: per-stream queues, round-robin
//! scheduling, the retransmission queue, congestion control (RFC 9260
//! section 7), and partial reliability (RFC 3758).
//!
//! With DATA, a message's fragments take consecutive TSNs, so streams take
//! turns a whole message at a time. With I-DATA (RFC 8260), each stream has
//! at most one message being cut at once and streams take turns per chunk,
//! so a small message waits behind one chunk of a large one, not all of it.

const std = @import("std");
const chunk = @import("chunk.zig");
const Allocator = std.mem.Allocator;

const before = chunk.before;
const atOrBefore = chunk.atOrBefore;
const ms = std.time.ns_per_ms;

pub const Options = struct {
    unordered: bool = false,
    /// Abandon after this many retransmissions.
    max_retransmits: ?u16 = null,
    /// Abandon once this much time has passed since `send`.
    lifetime_ms: ?u32 = null,
    /// Skips the `limit` check, for DCEP messages, which the channel count
    /// bounds, and messages the caller already admitted against its own view
    /// of the buffer.
    admitted: bool = false,
};

pub const Timing = struct {
    rto_initial_ms: u32 = 500,
    rto_min_ms: u32 = 200,
    rto_max_ms: u32 = 10_000,
};

const Message = struct {
    data: []u8,
    stream: u16,
    /// SSN with DATA, MID with I-DATA; assigned when the first chunk is cut.
    mid: u32 = 0,
    ppid: u32,
    options: Options,
    expires_at: ?u64,
    /// Bytes already cut into chunks.
    sent: u32 = 0,
    next_fsn: u32 = 0,
    /// Counted in `Sender.fragmented_bytes` until freed.
    fragmented: bool = false,
    /// Chunks still in the retransmission queue.
    chunks: u32 = 0,
    /// TSN of the first chunk, once cut.
    first_tsn: u32 = 0,
    abandoned: bool = false,

    fn fullySent(m: *const Message) bool {
        return m.sent == m.data.len;
    }
};

const Outstanding = struct {
    tsn: u32,
    message: *Message,
    offset: u32,
    fsn: u32,
    len: u16,
    flags: chunk.DataFlags,
    sent_at: u64,
    transmissions: u8 = 1,
    misses: u8 = 0,
    fast_retransmitted: bool = false,
    /// `reneged` lasts only within `Sender.onSack`.
    state: enum { in_flight, gap_acked, retransmit, abandoned, reneged } = .in_flight,
};

pub const Stream = struct {
    next_ordered: u32 = 0,
    next_unordered: u32 = 0,
    queue: std.Deque(*Message) = .empty,
    /// The message being cut into chunks.
    current: ?*Message = null,
    /// Bytes accepted but not yet cut into chunks.
    buffered: usize = 0,
    low_threshold: usize = 0,
    /// `cost` of the stream's messages still allocated.
    charged: usize = 0,
};

/// What a message of `len` bytes counts against `Sender.limit` until it is
/// freed: its payload and bookkeeping, so tiny messages cannot amplify memory.
pub fn cost(len: usize) usize {
    return len + @sizeOf(Message);
}

/// Whether a stream already charged `stream` may take `amount` more while the
/// association is charged `total` of `limit`. A stream may hold at most three
/// times what stays free, so a quarter of `limit` is always left to streams
/// with less queued, however busy one gets.
pub fn admits(limit: usize, total: usize, stream: usize, amount: usize) bool {
    if (total > limit or amount > limit - total) return false;
    return @as(u64, stream) + amount <= 3 * @as(u64, limit - total - amount);
}

/// The largest `cost` one stream can ever be admitted, with nothing else held.
pub fn largestAdmissible(limit: usize) usize {
    return @intCast(3 * @as(u64, limit) / 4);
}

pub const Sender = struct {
    allocator: Allocator,
    timing: Timing,

    next_tsn: u32,
    cumulative_ack: u32,
    advanced_ack: u32,
    outstanding: std.Deque(Outstanding) = .empty,
    flight_size: usize = 0,
    /// Number of chunks marked for retransmission; avoids scanning an idle queue.
    retransmits: usize = 0,
    /// Chunks acknowledged only by gap blocks, which a SACK without them reneges.
    gap_acked: usize = 0,

    mtu: usize,
    cwnd: usize,
    ssthresh: usize,
    partial_bytes_acked: usize = 0,
    peer_rwnd: usize,
    /// Window in the latest SACK, before subtracting what is in flight.
    advertised_rwnd: usize,
    fast_recovery_exit: ?u32 = null,
    fast_retransmit_pending: bool = false,

    rto: u64,
    srtt: ?u64 = null,
    rttvar: u64 = 0,
    rtt_tsn: ?u32 = null,
    t3_at: ?u64 = null,

    streams: std.array_hash_map.Auto(u16, Stream) = .empty,
    round_robin: usize = 0,
    interleaving: bool = false,
    /// Without I-DATA, the one stream whose current message is being cut.
    busy: ?u16 = null,
    /// The peer's receive buffer, from its INIT.
    peer_buffer: usize,
    /// Size of the multi-chunk messages started and not yet fully acknowledged.
    fragmented_bytes: usize = 0,
    /// Bytes held for sending or retransmission.
    held: usize = 0,
    /// `cost` of every message still allocated, bounded by `limit` except
    /// for messages enqueued as already admitted.
    charged: usize = 0,
    limit: usize,
    forward_tsn_needed: bool = false,
    partial_reliability: bool = true,
    /// Number of queued or outstanding messages with a lifetime, used to skip expiry scans.
    expiring: usize = 0,
    /// Streams whose buffered amount crossed below their threshold.
    low_events: std.ArrayList(u16) = .empty,

    pub fn init(allocator: Allocator, initial_tsn: u32, mtu: usize, peer_rwnd: usize, limit: usize, initial_cwnd_mtus: u8, timing: Timing) Sender {
        return .{
            .allocator = allocator,
            .timing = timing,
            .next_tsn = initial_tsn,
            .cumulative_ack = initial_tsn -% 1,
            .advanced_ack = initial_tsn -% 1,
            .mtu = mtu,
            .cwnd = @as(usize, initial_cwnd_mtus) * mtu,
            .ssthresh = peer_rwnd,
            .peer_rwnd = peer_rwnd,
            .advertised_rwnd = peer_rwnd,
            .peer_buffer = peer_rwnd,
            .limit = limit,
            .rto = @as(u64, timing.rto_initial_ms) * ms,
        };
    }

    pub fn deinit(s: *Sender) void {
        for (s.streams.values()) |*st| {
            const m = st.current orelse continue;
            st.current = null;
            m.abandoned = true;
            if (m.chunks == 0) s.destroy(m);
        }
        while (s.outstanding.popFront()) |o| s.release(o.message);
        s.outstanding.deinit(s.allocator);
        var streams = s.streams.iterator();
        while (streams.next()) |entry| {
            const st = entry.value_ptr;
            while (st.queue.popFront()) |m| s.destroy(m);
            st.queue.deinit(s.allocator);
        }
        s.streams.deinit(s.allocator);
        s.low_events.deinit(s.allocator);
    }

    /// A message and its payload share one allocation.
    fn destroy(s: *Sender, m: *Message) void {
        const charge = cost(m.data.len);
        s.charged -= charge;
        s.streams.getPtr(m.stream).?.charged -= charge;
        if (m.expires_at != null) s.expiring -= 1;
        if (m.fragmented) s.fragmented_bytes -= m.data.len;
        const block: [*]align(@alignOf(Message)) u8 = @ptrCast(m);
        s.allocator.free(block[0 .. @sizeOf(Message) + m.data.len]);
    }

    /// Frees a finished or abandoned message when its last chunk is released.
    fn release(s: *Sender, m: *Message) void {
        m.chunks -= 1;
        if (m.chunks == 0 and (m.fullySent() or m.abandoned)) s.destroy(m);
    }

    pub fn bufferedAmount(s: *const Sender, id: u16) usize {
        const st = s.streams.getPtr(id) orelse return 0;
        return st.buffered;
    }

    pub fn setLowThreshold(s: *Sender, id: u16, threshold: usize) !void {
        const entry = try s.streams.getOrPut(s.allocator, id);
        if (!entry.found_existing) entry.value_ptr.* = .{};
        entry.value_ptr.low_threshold = threshold;
    }

    /// Copies `data` into the send queue. Fails with `error.WouldBlock` rather
    /// than ever dropping a message silently.
    pub fn enqueue(s: *Sender, now: u64, id: u16, ppid: u32, data: []const u8, options: Options) error{ WouldBlock, OutOfMemory }!void {
        std.debug.assert(data.len > 0);
        const charge = cost(data.len);
        const stream_charged = if (s.streams.getPtr(id)) |st| st.charged else 0;
        if (!options.admitted and !admits(s.limit, s.charged, stream_charged, charge)) return error.WouldBlock;

        const entry = try s.streams.getOrPut(s.allocator, id);
        if (!entry.found_existing) entry.value_ptr.* = .{};
        const st = entry.value_ptr;
        try st.queue.ensureUnusedCapacity(s.allocator, 1);

        const block = try s.allocator.alignedAlloc(u8, .of(Message), @sizeOf(Message) + data.len);
        const m: *Message = @ptrCast(block.ptr);
        const payload = block[@sizeOf(Message)..];
        @memcpy(payload, data);
        m.* = .{
            .data = payload,
            .stream = id,
            .ppid = ppid,
            .options = options,
            .expires_at = if (options.lifetime_ms) |l| now + @as(u64, l) * ms else null,
        };
        st.queue.pushBackAssumeCapacity(m);
        if (m.expires_at != null) s.expiring += 1;
        st.buffered += data.len;
        st.charged += charge;
        s.held += data.len;
        s.charged += charge;
    }

    pub fn streamCharged(s: *const Sender, id: u16) usize {
        const st = s.streams.getPtr(id) orelse return 0;
        return st.charged;
    }

    pub fn hasQueued(s: *const Sender, id: u16) bool {
        const st = s.streams.getPtr(id) orelse return false;
        return st.queue.len > 0 or st.current != null;
    }

    pub fn idle(s: *const Sender) bool {
        return s.outstanding.len == 0 and !s.hasUnsent();
    }

    fn hasUnsent(s: *const Sender) bool {
        for (s.streams.values()) |st| if (st.queue.len > 0 or st.current != null) return true;
        return false;
    }

    /// Like `hasUnsent`, but leaves out messages waiting for `mayStart`.
    fn hasSendable(s: *const Sender) bool {
        for (s.streams.values()) |st| {
            if (st.current != null) return true;
            if (st.queue.front()) |m| if (s.mayStart(m)) return true;
        }
        return false;
    }

    /// With I-DATA, the receiver holds every started message's fragments
    /// until it completes, and only ever takes the next TSN past a full
    /// window. Messages that span chunks start only while all of them
    /// together fit the peer's buffer, or reassembly could stall for good.
    fn mayStart(s: *const Sender, m: *const Message) bool {
        if (!s.interleaving or s.fragmented_bytes == 0 or m.data.len <= s.maxChunkPayload()) return true;
        return s.fragmented_bytes + m.data.len <= s.peer_buffer;
    }

    /// Restarts the stream's sequence numbers after a reset (RFC 6525; RFC 8260 section 2.3.2).
    pub fn resetStream(s: *Sender, id: u16) void {
        if (s.streams.getPtr(id)) |st| {
            st.next_ordered = 0;
            st.next_unordered = 0;
        }
    }

    pub fn maxChunkPayload(s: *const Sender) usize {
        const header: usize = if (s.interleaving) chunk.idata_header_len else chunk.data_header_len;
        return (s.mtu - chunk.common_header_len - header) & ~@as(usize, 3);
    }

    /// The message to cut the next chunk from, and its stream's index.
    fn nextMessage(s: *Sender, now: u64) ?struct { *Message, usize } {
        if (s.busy) |id| {
            const index = s.streams.getIndex(id).?;
            return .{ s.streams.values()[index].current.?, index };
        }
        const count = s.streams.count();
        var tried: usize = 0;
        while (tried < count) : (tried += 1) {
            if (s.round_robin >= count) s.round_robin = 0;
            const index = s.round_robin;
            const st = &s.streams.values()[index];
            s.round_robin += 1;
            if (st.current) |m| return .{ m, index };
            while (st.queue.front()) |m| {
                if (m.expires_at) |at| {
                    if (now >= at and s.partial_reliability) {
                        _ = st.queue.popFront();
                        s.dropUnsent(m);
                        s.destroy(m);
                        continue;
                    }
                }
                if (!s.mayStart(m)) break;
                _ = st.queue.popFront();
                if (m.data.len > s.maxChunkPayload()) {
                    m.fragmented = true;
                    s.fragmented_bytes += m.data.len;
                }
                if (m.options.unordered) {
                    // DATA carries no sequence number for unordered messages.
                    if (s.interleaving) {
                        m.mid = st.next_unordered;
                        st.next_unordered +%= 1;
                    }
                } else {
                    m.mid = st.next_ordered;
                    st.next_ordered = if (s.interleaving) st.next_ordered +% 1 else @as(u16, @truncate(st.next_ordered)) +% 1;
                }
                st.current = m;
                if (!s.interleaving) s.busy = m.stream;
                return .{ m, index };
            }
        }
        return null;
    }

    fn finishCurrent(s: *Sender, m: *Message) void {
        const st = s.streams.getPtr(m.stream).?;
        if (st.current == m) st.current = null;
        if (s.busy == m.stream) s.busy = null;
    }

    fn dropUnsent(s: *Sender, m: *Message) void {
        const unsent = m.data.len - m.sent;
        s.held -= unsent;
        s.reduceBuffered(m.stream, unsent);
    }

    fn reduceBuffered(s: *Sender, id: u16, amount: usize) void {
        const st = s.streams.getPtr(id).?;
        const was_above = st.buffered > st.low_threshold;
        st.buffered -= amount;
        if (was_above and st.buffered <= st.low_threshold) s.low_events.append(s.allocator, id) catch {};
    }

    pub fn timeout(s: *const Sender) ?u64 {
        return s.t3_at;
    }

    fn startT3(s: *Sender, now: u64) void {
        if (s.t3_at == null) s.t3_at = now + s.rto;
    }

    fn restartT3(s: *Sender, now: u64) void {
        s.t3_at = if (s.outstanding.len > 0) now + s.rto else null;
    }

    fn setState(s: *Sender, o: *Outstanding, state: @FieldType(Outstanding, "state")) void {
        if (o.state == .retransmit) s.retransmits -= 1;
        if (o.state == .gap_acked) s.gap_acked -= 1;
        if (state == .retransmit) s.retransmits += 1;
        if (state == .gap_acked) s.gap_acked += 1;
        o.state = state;
    }

    /// Writes retransmissions, then new data, into `w` within the congestion
    /// and receive windows. Returns whether anything was written.
    pub fn write(s: *Sender, now: u64, w: *chunk.Writer) bool {
        var wrote = false;

        // A fast retransmission goes out at once, ignoring cwnd (RFC 9260 section 7.2.4).
        const ignore_cwnd = s.fast_retransmit_pending;
        s.fast_retransmit_pending = false;
        var i: usize = 0;
        while (i < s.outstanding.len and s.retransmits > 0) : (i += 1) {
            const o = s.outstanding.atPtr(i);
            if (o.state != .retransmit) continue;
            if (!ignore_cwnd and s.flight_size + o.len > s.cwnd and s.flight_size > 0) return wrote;
            if (!s.writeChunk(w, o)) return wrote;
            s.setState(o, .in_flight);
            o.transmissions +|= 1;
            o.sent_at = now;
            o.misses = 0;
            if (s.rtt_tsn == o.tsn) s.rtt_tsn = null;
            s.flight_size += o.len;
            s.peer_rwnd -|= o.len;
            wrote = true;
            s.startT3(now);
        }

        while (true) {
            if (s.flight_size > 0 and s.flight_size >= s.cwnd) break;
            if (s.peer_rwnd == 0 and s.flight_size > 0) break;
            const m, _ = s.nextMessage(now) orelse break;

            const remaining = m.data.len - m.sent;
            const header: usize = if (s.interleaving) chunk.idata_header_len else chunk.data_header_len;
            const space = w.remaining() -| header;
            const room = @min(space & ~@as(usize, 3), s.maxChunkPayload());
            if (room == 0) break;
            const len: u16 = @intCast(@min(remaining, room));
            // New data must fit the peer's window (RFC 9260 section 6.1, rule A),
            // except one chunk that probes a closed window with nothing in flight.
            if (s.flight_size > 0 and s.peer_rwnd < len) break;
            // Splitting a message that would fit a packet of its own only adds a
            // chunk header and a reassembly on the other side, so it waits instead.
            if (len < remaining and !w.isEmpty() and (remaining <= s.maxChunkPayload() or room < 64)) break;

            s.outstanding.ensureUnusedCapacity(s.allocator, 1) catch break;
            const flags: chunk.DataFlags = .{
                .begin = m.sent == 0,
                .end = m.sent + len == m.data.len,
                .unordered = m.options.unordered,
            };
            const o: Outstanding = .{
                .tsn = s.next_tsn,
                .message = m,
                .offset = m.sent,
                .fsn = m.next_fsn,
                .len = len,
                .flags = flags,
                .sent_at = now,
            };
            if (!s.writeChunk(w, &o)) break;

            s.outstanding.pushBackAssumeCapacity(o);
            s.next_tsn +%= 1;
            if (m.sent == 0) m.first_tsn = o.tsn;
            m.sent += len;
            m.next_fsn +%= 1;
            m.chunks += 1;
            if (m.fullySent()) s.finishCurrent(m);
            s.reduceBuffered(m.stream, len);
            s.flight_size += len;
            s.peer_rwnd -|= len;
            if (s.rtt_tsn == null) s.rtt_tsn = o.tsn;
            wrote = true;
            s.startT3(now);
        }
        return wrote;
    }

    fn writeChunk(s: *Sender, w: *chunk.Writer, o: *const Outstanding) bool {
        const m = o.message;
        if (s.interleaving) {
            const value = w.chunk(.idata, @bitCast(o.flags), 16 + @as(usize, o.len)) orelse return false;
            std.mem.writeInt(u32, value[0..4], o.tsn, .big);
            std.mem.writeInt(u16, value[4..6], m.stream, .big);
            @memset(value[6..8], 0);
            std.mem.writeInt(u32, value[8..12], m.mid, .big);
            // The first fragment carries the PPID where the others carry their FSN.
            std.mem.writeInt(u32, value[12..16], if (o.flags.begin) m.ppid else o.fsn, .big);
            @memcpy(value[16..], m.data[o.offset..][0..o.len]);
            return true;
        }
        const value = w.chunk(.data, @bitCast(o.flags), 12 + @as(usize, o.len)) orelse return false;
        std.mem.writeInt(u32, value[0..4], o.tsn, .big);
        std.mem.writeInt(u16, value[4..6], m.stream, .big);
        std.mem.writeInt(u16, value[6..8], @truncate(m.mid), .big);
        std.mem.writeInt(u32, value[8..12], m.ppid, .big);
        @memcpy(value[12..], m.data[o.offset..][0..o.len]);
        return true;
    }

    pub const AckError = error{ProtocolViolation};

    /// Processes a SACK. Returns whether it acknowledged new data, which resets
    /// the association error counter.
    pub fn onSack(s: *Sender, now: u64, sack: *const chunk.Sack) AckError!bool {
        const cum = sack.cumulative_tsn;
        // Stale SACKs, delayed behind newer ones, carry no information.
        if (before(cum, s.cumulative_ack)) return false;
        if (!before(cum, s.next_tsn)) return error.ProtocolViolation;

        const flight_before = s.flight_size;
        var acked_bytes: usize = 0;
        var highest_newly_acked: ?u32 = null;
        const cum_advanced = cum != s.cumulative_ack;

        while (s.outstanding.front()) |o| {
            if (!atOrBefore(o.tsn, cum)) break;
            const front = s.outstanding.popFront().?;
            if (front.state == .retransmit) s.retransmits -= 1;
            if (front.state == .gap_acked) s.gap_acked -= 1;
            if (front.state == .in_flight or front.state == .retransmit) {
                if (front.state == .in_flight) s.flight_size -= front.len;
                acked_bytes += front.len;
                highest_newly_acked = front.tsn;
                s.sampleRtt(now, &front);
            }
            if (front.state != .abandoned) s.held -= front.len;
            s.release(front.message);
        }
        s.cumulative_ack = cum;
        if (before(s.advanced_ack, cum)) s.advanced_ack = cum;

        // Gap blocks are offsets from the cumulative TSN; blocks outside what
        // was sent are ignored rather than trusted.
        var gap_index: usize = 0;
        var i: usize = 0;
        var reneged = false;
        // With no gap blocks and nothing gap-acked before, nothing changes.
        if (!sack.reports_gaps or (sack.gapCount() == 0 and s.gap_acked == 0)) i = s.outstanding.len;
        while (i < s.outstanding.len) : (i += 1) {
            const o = s.outstanding.atPtr(i);
            const offset = o.tsn -% cum;
            var in_gap = false;
            while (gap_index < sack.gapCount()) {
                const g = sack.gap(gap_index);
                if (offset > g.end) {
                    gap_index += 1;
                    continue;
                }
                in_gap = offset >= g.start;
                break;
            }
            if (in_gap) {
                if (o.state == .in_flight or o.state == .retransmit) {
                    if (o.state == .in_flight) s.flight_size -= o.len;
                    acked_bytes += o.len;
                    highest_newly_acked = o.tsn;
                    s.sampleRtt(now, o);
                    s.setState(o, .gap_acked);
                }
            } else if (o.state == .gap_acked) {
                // The receiver reneged, or this SACK was overtaken by a newer
                // one: count a miss and let fast retransmit or T3 recover it
                // (RFC 9260 section 6.2.1).
                s.setState(o, .reneged);
                reneged = true;
            }
        }

        if (highest_newly_acked) |highest| s.countMisses(highest);
        // After countMisses, so this SACK counts one miss for them, not two.
        if (reneged) {
            for (0..s.outstanding.len) |j| {
                const o = s.outstanding.atPtr(j);
                if (o.state != .reneged) continue;
                s.setState(o, .in_flight);
                s.flight_size += o.len;
                // A peer can flip the gap on and off without end.
                o.misses +|= 1;
            }
        }

        if (s.fast_recovery_exit) |exit| {
            if (!before(cum, exit)) s.fast_recovery_exit = null;
        }
        if (cum_advanced and s.fast_recovery_exit == null and flight_before >= s.cwnd) {
            if (s.cwnd <= s.ssthresh) {
                s.cwnd += @min(acked_bytes, s.mtu);
            } else {
                s.partial_bytes_acked += acked_bytes;
                if (s.partial_bytes_acked >= s.cwnd) {
                    s.partial_bytes_acked -= s.cwnd;
                    s.cwnd += s.mtu;
                }
            }
        }
        if (s.flight_size == 0) s.partial_bytes_acked = 0;

        s.peer_rwnd = @as(usize, sack.a_rwnd) -| s.flight_size;
        s.advertised_rwnd = sack.a_rwnd;
        if (cum_advanced) s.restartT3(now) else if (s.outstanding.len == 0) s.t3_at = null;
        if (reneged) s.startT3(now);

        s.updateAdvancedAck();
        return acked_bytes > 0;
    }

    fn countMisses(s: *Sender, highest: u32) void {
        var i: usize = 0;
        while (i < s.outstanding.len) : (i += 1) {
            const o = s.outstanding.atPtr(i);
            if (!before(o.tsn, highest)) break;
            if (o.state != .in_flight or o.fast_retransmitted) continue;
            o.misses += 1;
            if (o.misses < 3) continue;
            o.fast_retransmitted = true;
            if (s.fast_recovery_exit == null) {
                s.ssthresh = @max(s.cwnd / 2, 4 * s.mtu);
                s.cwnd = s.ssthresh;
                s.partial_bytes_acked = 0;
                s.fast_recovery_exit = s.next_tsn -% 1;
            }
            s.markForRetransmit(o);
            s.fast_retransmit_pending = true;
        }
    }

    fn markForRetransmit(s: *Sender, o: *Outstanding) void {
        if (o.state == .in_flight) s.flight_size -= o.len;
        s.setState(o, .retransmit);
        const m = o.message;
        if (!s.partial_reliability or m.abandoned) return;
        if (m.options.max_retransmits) |limit| {
            if (o.transmissions > limit) s.abandon(m);
        }
    }

    fn sampleRtt(s: *Sender, now: u64, o: *const Outstanding) void {
        const tsn = s.rtt_tsn orelse return;
        if (o.tsn != tsn) return;
        s.rtt_tsn = null;
        // Karn's algorithm: retransmitted chunks give ambiguous samples.
        if (o.transmissions != 1) return;
        s.updateRto(now - o.sent_at);
    }

    pub fn updateRto(s: *Sender, rtt: u64) void {
        if (s.srtt) |srtt| {
            const delta = if (srtt > rtt) srtt - rtt else rtt - srtt;
            s.rttvar = (3 * s.rttvar + delta) / 4;
            s.srtt = (7 * srtt + rtt) / 8;
        } else {
            s.srtt = rtt;
            s.rttvar = rtt / 2;
        }
        const rto = s.srtt.? + @max(4 * s.rttvar, ms);
        s.rto = std.math.clamp(rto, @as(u64, s.timing.rto_min_ms) * ms, @as(u64, s.timing.rto_max_ms) * ms);
    }

    /// The receiver's window cannot take a full chunk and a single chunk is
    /// outstanding: a window probe, whose loss says nothing about the path.
    pub fn probingZeroWindow(s: *const Sender) bool {
        if (s.advertised_rwnd >= s.maxChunkPayload()) return false;
        var unacknowledged: usize = 0;
        var i: usize = 0;
        while (i < s.outstanding.len) : (i += 1) {
            const state = s.outstanding.atPtr(i).state;
            if (state == .in_flight or state == .retransmit) unacknowledged += 1;
            if (unacknowledged > 1) return false;
        }
        return true;
    }

    /// T3-rtx expiry (RFC 9260 section 6.3.3).
    pub fn onT3(s: *Sender, now: u64) void {
        s.t3_at = null;
        if (s.outstanding.len == 0) return;
        s.rto = @min(s.rto * 2, @as(u64, s.timing.rto_max_ms) * ms);
        s.ssthresh = @max(s.cwnd / 2, 4 * s.mtu);
        s.cwnd = s.mtu;
        s.partial_bytes_acked = 0;
        s.fast_recovery_exit = null;
        s.rtt_tsn = null;

        var i: usize = 0;
        while (i < s.outstanding.len) : (i += 1) {
            const o = s.outstanding.atPtr(i);
            if (o.state == .in_flight or o.state == .retransmit) s.markForRetransmit(o);
        }
        s.updateAdvancedAck();
        if (s.forward_tsn_needed or s.advanced_ack != s.cumulative_ack) s.forward_tsn_needed = true;
        s.startT3(now);
    }

    /// Abandons every chunk of `m`, sent or not (RFC 3758 section 3.5).
    fn abandon(s: *Sender, m: *Message) void {
        m.abandoned = true;
        // Only the message's own span of the queue is visited, so abandoning
        // many messages stays linear.
        var i = s.indexOf(m.first_tsn) orelse 0;
        var left = m.chunks;
        while (left > 0 and i < s.outstanding.len) : (i += 1) {
            const o = s.outstanding.atPtr(i);
            if (o.message != m) continue;
            left -= 1;
            if (o.state == .abandoned) continue;
            if (o.state == .in_flight) s.flight_size -= o.len;
            s.held -= o.len;
            s.setState(o, .abandoned);
            // An abandoned chunk is never acked, so it can no longer time a round trip.
            if (s.rtt_tsn == o.tsn) s.rtt_tsn = null;
        }
        if (!m.fullySent()) {
            // The rest is never sent. One abandoned TSN stands in for it, so a
            // FORWARD-TSN naming the message always follows, even once the
            // receiver holds every chunk that was sent.
            const rest: Outstanding = .{
                .tsn = s.next_tsn,
                .message = m,
                .offset = m.sent,
                .fsn = m.next_fsn,
                .len = 0,
                .flags = .{ .begin = false, .end = true, .unordered = m.options.unordered },
                .sent_at = 0,
                .state = .abandoned,
            };
            s.dropUnsent(m);
            m.sent = @intCast(m.data.len);
            s.finishCurrent(m);
            // ponytail: without memory the receiver keeps the partial message until a reset.
            if (s.outstanding.ensureUnusedCapacity(s.allocator, 1)) {
                s.outstanding.pushBackAssumeCapacity(rest);
                s.next_tsn +%= 1;
                m.chunks += 1;
            } else |_| {}
        }
        s.updateAdvancedAck();
    }

    /// Abandons messages whose lifetime ran out while waiting for an ack.
    pub fn expire(s: *Sender, now: u64) void {
        if (!s.partial_reliability or s.expiring == 0) return;
        var i: usize = 0;
        while (i < s.outstanding.len) : (i += 1) {
            const o = s.outstanding.atPtr(i);
            if (o.state == .abandoned or o.state == .gap_acked) continue;
            const at = o.message.expires_at orelse continue;
            if (now >= at) s.abandon(o.message);
        }
    }

    pub fn nextExpiry(s: *const Sender) ?u64 {
        if (!s.partial_reliability or s.expiring == 0) return null;
        var next: ?u64 = null;
        var i: usize = 0;
        while (i < s.outstanding.len) : (i += 1) {
            const o = s.outstanding.atPtr(i);
            if (o.state == .abandoned or o.state == .gap_acked) continue;
            const at = o.message.expires_at orelse continue;
            if (next == null or at < next.?) next = at;
        }
        return next;
    }

    /// Where `tsn` sits in `outstanding`, which holds consecutive TSNs.
    fn indexOf(s: *const Sender, tsn: u32) ?usize {
        const front = s.outstanding.front() orelse return null;
        const i = tsn -% front.tsn;
        return if (i < s.outstanding.len) i else null;
    }

    fn updateAdvancedAck(s: *Sender) void {
        if (!s.partial_reliability) return;
        if (before(s.advanced_ack, s.cumulative_ack)) s.advanced_ack = s.cumulative_ack;
        while (s.indexOf(s.advanced_ack +% 1)) |i| {
            const o = s.outstanding.atPtr(i);
            if (o.state != .abandoned) break;
            s.advanced_ack = o.tsn;
        }
        if (s.advanced_ack != s.cumulative_ack) s.forward_tsn_needed = true;
    }

    /// Writes FORWARD-TSN, or I-FORWARD-TSN, naming the highest abandoned
    /// message of each stream.
    pub fn writeForwardTsn(s: *Sender, w: *chunk.Writer) bool {
        if (!s.forward_tsn_needed) return true;
        if (s.advanced_ack == s.cumulative_ack) {
            s.forward_tsn_needed = false;
            return true;
        }

        var entries: [64]chunk.ForwardTsn.Entry = undefined;
        var count: usize = 0;
        var new_cumulative = s.advanced_ack;
        var i: usize = 0;
        while (i < s.outstanding.len) : (i += 1) {
            const o = s.outstanding.atPtr(i);
            if (!atOrBefore(o.tsn, s.advanced_ack)) break;
            const unordered = o.flags.unordered;
            if (unordered and !s.interleaving) continue;
            const m = o.message;
            for (entries[0..count]) |*e| {
                if (e.stream == m.stream and e.unordered == unordered) {
                    if (s.interleaving and before(e.mid, m.mid)) e.mid = m.mid;
                    if (!s.interleaving and before(@as(u16, @truncate(e.mid)), @as(u16, @truncate(m.mid)))) e.mid = m.mid;
                    break;
                }
            } else {
                if (count == entries.len) {
                    new_cumulative = o.tsn -% 1;
                    break;
                }
                entries[count] = .{ .stream = m.stream, .unordered = unordered, .mid = m.mid };
                count += 1;
            }
        }

        const size: usize = if (s.interleaving) 8 else 4;
        const value = w.chunk(if (s.interleaving) .iforward_tsn else .forward_tsn, 0, 4 + count * size) orelse return false;
        std.mem.writeInt(u32, value[0..4], new_cumulative, .big);
        for (entries[0..count], 0..) |e, j| {
            const at = value[4 + j * size ..];
            std.mem.writeInt(u16, at[0..2], e.stream, .big);
            if (s.interleaving) {
                std.mem.writeInt(u16, at[2..4], @intFromBool(e.unordered), .big);
                std.mem.writeInt(u32, at[4..8], e.mid, .big);
            } else {
                std.mem.writeInt(u16, at[2..4], @truncate(e.mid), .big);
            }
        }
        // A shortened one is continued after its SACK, through updateAdvancedAck.
        s.forward_tsn_needed = false;
        return true;
    }

    pub fn hasRetransmissions(s: *const Sender) bool {
        return s.retransmits > 0;
    }

    pub fn wantsToSend(s: *const Sender) bool {
        if (s.forward_tsn_needed or s.fast_retransmit_pending) return true;
        const window_open = s.flight_size == 0 or (s.flight_size < s.cwnd and s.peer_rwnd > 0);
        if (!window_open) return false;
        return s.hasRetransmissions() or s.hasSendable();
    }
};
