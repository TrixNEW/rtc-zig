//! Outgoing side of an association: per-stream queues, round-robin
//! scheduling at message granularity, the retransmission queue, congestion
//! control (RFC 9260 section 7), and partial reliability (RFC 3758).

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
};

pub const Timing = struct {
    rto_initial_ms: u32 = 500,
    rto_min_ms: u32 = 200,
    rto_max_ms: u32 = 10_000,
};

const Message = struct {
    data: []u8,
    stream: u16,
    ssn: u16 = 0,
    ppid: u32,
    options: Options,
    expires_at: ?u64,
    /// Bytes already cut into chunks.
    sent: u32 = 0,
    /// Chunks still in the retransmission queue.
    chunks: u32 = 0,
    abandoned: bool = false,

    fn fullySent(m: *const Message) bool {
        return m.sent == m.data.len;
    }
};

const Outstanding = struct {
    tsn: u32,
    message: *Message,
    offset: u32,
    len: u16,
    flags: chunk.DataFlags,
    sent_at: u64,
    transmissions: u8 = 1,
    misses: u8 = 0,
    fast_retransmitted: bool = false,
    state: enum { in_flight, gap_acked, retransmit, abandoned } = .in_flight,
};

pub const Stream = struct {
    next_ssn: u16 = 0,
    queue: std.Deque(*Message) = .empty,
    /// Bytes accepted but not yet cut into chunks.
    buffered: usize = 0,
    low_threshold: usize = 0,
};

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
    current: ?*Message = null,
    /// Bytes held for sending or retransmission, bounded by `limit`.
    held: usize = 0,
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
            .limit = limit,
            .rto = @as(u64, timing.rto_initial_ms) * ms,
        };
    }

    pub fn deinit(s: *Sender) void {
        if (s.current) |m| {
            s.current = null;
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
        if (m.expires_at != null) s.expiring -= 1;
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
        if (s.held + data.len > s.limit) return error.WouldBlock;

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
        s.held += data.len;
    }

    pub fn hasQueued(s: *const Sender, id: u16) bool {
        const st = s.streams.getPtr(id) orelse return false;
        return st.queue.len > 0 or (s.current != null and s.current.?.stream == id);
    }

    pub fn idle(s: *const Sender) bool {
        return s.outstanding.len == 0 and s.current == null and s.allQueuesEmpty();
    }

    fn allQueuesEmpty(s: *const Sender) bool {
        for (s.streams.values()) |st| if (st.queue.len > 0) return false;
        return true;
    }

    pub fn resetStream(s: *Sender, id: u16) void {
        if (s.streams.getPtr(id)) |st| st.next_ssn = 0;
    }

    fn maxChunkPayload(s: *const Sender) usize {
        return (s.mtu - chunk.common_header_len - chunk.data_header_len) & ~@as(usize, 3);
    }

    /// Picks the next message in round-robin order. A message is never
    /// interleaved with another once its first chunk has a TSN.
    fn nextMessage(s: *Sender, now: u64) ?*Message {
        if (s.current) |m| return m;
        const count = s.streams.count();
        var tried: usize = 0;
        while (tried < count) : (tried += 1) {
            if (s.round_robin >= count) s.round_robin = 0;
            const st = &s.streams.values()[s.round_robin];
            s.round_robin += 1;
            while (st.queue.front()) |m| {
                if (m.expires_at) |at| {
                    if (now >= at and s.partial_reliability) {
                        _ = st.queue.popFront();
                        s.dropUnsent(m);
                        s.destroy(m);
                        continue;
                    }
                }
                _ = st.queue.popFront();
                if (!m.options.unordered) {
                    m.ssn = st.next_ssn;
                    st.next_ssn +%= 1;
                }
                s.current = m;
                return m;
            }
        }
        return null;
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
        if (state == .retransmit) s.retransmits += 1;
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
            const m = s.nextMessage(now) orelse break;

            const remaining = m.data.len - m.sent;
            const space = w.remaining() -| (4 + 12);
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
                .len = len,
                .flags = flags,
                .sent_at = now,
            };
            if (!s.writeChunk(w, &o)) break;

            s.outstanding.pushBackAssumeCapacity(o);
            s.next_tsn +%= 1;
            m.sent += len;
            m.chunks += 1;
            if (m.fullySent()) s.current = null;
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
        _ = s;
        const value = w.chunk(.data, @bitCast(o.flags), 12 + @as(usize, o.len)) orelse return false;
        const m = o.message;
        std.mem.writeInt(u32, value[0..4], o.tsn, .big);
        std.mem.writeInt(u16, value[4..6], m.stream, .big);
        std.mem.writeInt(u16, value[6..8], m.ssn, .big);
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
                // The receiver reneged; the chunk must be sent again.
                s.setState(o, .retransmit);
            }
        }

        if (highest_newly_acked) |highest| s.countMisses(highest);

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

    /// The receiver's window cannot take a full chunk, so what is in flight
    /// is a window probe rather than a sign of loss.
    pub fn probingZeroWindow(s: *const Sender) bool {
        return s.advertised_rwnd < s.maxChunkPayload();
    }

    /// T3-rtx expiry (RFC 9260 section 6.3.3).
    pub fn onT3(s: *Sender, now: u64) void {
        s.t3_at = null;
        if (s.outstanding.len == 0) return;
        s.rto = @min(s.rto * 2, @as(u64, s.timing.rto_max_ms) * ms);
        // Window probes do not affect cwnd (RFC 9260 section 6.1, rule A).
        if (!s.probingZeroWindow()) {
            s.ssthresh = @max(s.cwnd / 2, 4 * s.mtu);
            s.cwnd = s.mtu;
        }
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
        var i: usize = 0;
        while (i < s.outstanding.len) : (i += 1) {
            const o = s.outstanding.atPtr(i);
            if (o.message != m or o.state == .abandoned) continue;
            if (o.state == .in_flight) s.flight_size -= o.len;
            s.held -= o.len;
            s.setState(o, .abandoned);
            // An abandoned chunk is never acked, so it can no longer time a round trip.
            if (s.rtt_tsn == o.tsn) s.rtt_tsn = null;
        }
        if (!m.fullySent()) {
            // The rest never gets a TSN; the receiver discards the partial message.
            s.dropUnsent(m);
            m.sent = @intCast(m.data.len);
            if (s.current == m) s.current = null;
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

    fn updateAdvancedAck(s: *Sender) void {
        if (!s.partial_reliability) return;
        if (before(s.advanced_ack, s.cumulative_ack)) s.advanced_ack = s.cumulative_ack;
        var i: usize = 0;
        while (i < s.outstanding.len) : (i += 1) {
            const o = s.outstanding.atPtr(i);
            if (!before(s.advanced_ack, o.tsn)) continue;
            if (o.tsn != s.advanced_ack +% 1 or o.state != .abandoned) break;
            s.advanced_ack = o.tsn;
        }
        if (s.advanced_ack != s.cumulative_ack) s.forward_tsn_needed = true;
    }

    /// Writes FORWARD-TSN with the highest abandoned SSN of each ordered stream.
    pub fn writeForwardTsn(s: *Sender, w: *chunk.Writer) bool {
        if (!s.forward_tsn_needed) return true;
        if (s.advanced_ack == s.cumulative_ack) {
            s.forward_tsn_needed = false;
            return true;
        }

        var entries: [64]struct { stream: u16, ssn: u16 } = undefined;
        var count: usize = 0;
        var new_cumulative = s.advanced_ack;
        var i: usize = 0;
        while (i < s.outstanding.len) : (i += 1) {
            const o = s.outstanding.atPtr(i);
            if (!atOrBefore(o.tsn, s.advanced_ack)) break;
            if (o.flags.unordered) continue;
            const m = o.message;
            for (entries[0..count]) |*e| {
                if (e.stream == m.stream) {
                    if (before(e.ssn, m.ssn)) e.ssn = m.ssn;
                    break;
                }
            } else {
                if (count == entries.len) {
                    new_cumulative = o.tsn -% 1;
                    break;
                }
                entries[count] = .{ .stream = m.stream, .ssn = m.ssn };
                count += 1;
            }
        }

        const value = w.chunk(.forward_tsn, 0, 4 + count * 4) orelse return false;
        std.mem.writeInt(u32, value[0..4], new_cumulative, .big);
        for (entries[0..count], 0..) |e, j| {
            std.mem.writeInt(u16, value[4 + j * 4 ..][0..2], e.stream, .big);
            std.mem.writeInt(u16, value[6 + j * 4 ..][0..2], e.ssn, .big);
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
        return s.hasRetransmissions() or s.current != null or !s.allQueuesEmpty();
    }
};
