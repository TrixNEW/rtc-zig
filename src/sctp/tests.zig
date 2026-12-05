const std = @import("std");
const Association = @import("Association.zig");
const chunk = @import("chunk.zig");
const testing = std.testing;

const ms = std.time.ns_per_ms;
const mtu = 1160;

const Link = struct {
    loss: u8 = 0,
    duplicate: u8 = 0,
    delay_ms: u32 = 10,
    jitter_ms: u32 = 0,
};

const InFlight = struct {
    at: u64,
    to_b: bool,
    len: usize,
    bytes: [mtu]u8,
};

const Received = struct {
    stream: u16,
    data: []u8,
};

const Endpoint = struct {
    association: Association,
    received: std.ArrayList(Received) = .empty,
    established: bool = false,
    closed: ?Association.CloseReason = null,
    incoming_resets: usize = 0,
    outgoing_resets: usize = 0,

    fn deinit(e: *Endpoint) void {
        for (e.received.items) |r| testing.allocator.free(r.data);
        e.received.deinit(testing.allocator);
        e.association.deinit();
    }

    fn drain(e: *Endpoint) !void {
        while (e.association.pollEvent(std.math.maxInt(usize))) |event| switch (event) {
            .established => e.established = true,
            .message => |m| try e.received.append(testing.allocator, .{
                .stream = m.stream,
                .data = try testing.allocator.dupe(u8, m.data),
            }),
            .incoming_reset => e.incoming_resets += 1,
            .outgoing_reset => e.outgoing_resets += 1,
            .closed => |reason| e.closed = reason,
            .buffered_amount_low => {},
        };
    }
};

const Sim = struct {
    a: Endpoint,
    b: Endpoint,
    link: Link,
    prng: std.Random.DefaultPrng,
    now: u64 = 0,
    queue: std.ArrayList(InFlight) = .empty,

    fn init(sim: *Sim, seed: u64, link: Link, config: Association.Config) void {
        sim.* = .{ .a = undefined, .b = undefined, .link = link, .prng = .init(seed) };
        sim.a = .{ .association = undefined };
        sim.b = .{ .association = undefined };
        sim.a.association.init(testing.allocator, sim.prng.random(), config, mtu);
        sim.b.association.init(testing.allocator, sim.prng.random(), config, mtu);
    }

    fn deinit(sim: *Sim) void {
        sim.a.deinit();
        sim.b.deinit();
        sim.queue.deinit(testing.allocator);
    }

    fn random(sim: *Sim) std.Random {
        return sim.prng.random();
    }

    fn collect(sim: *Sim, from: *Endpoint, to_b: bool) !void {
        var buffer: [mtu]u8 = undefined;
        while (from.association.pollPacket(sim.now, &buffer)) |packet| {
            if (sim.random().uintLessThan(u8, 100) < sim.link.loss) continue;
            const copies: usize = if (sim.random().uintLessThan(u8, 100) < sim.link.duplicate) 2 else 1;
            for (0..copies) |_| {
                const jitter = if (sim.link.jitter_ms > 0) sim.random().uintLessThan(u32, sim.link.jitter_ms) else 0;
                var entry: InFlight = .{
                    .at = sim.now + @as(u64, sim.link.delay_ms + jitter) * ms,
                    .to_b = to_b,
                    .len = packet.len,
                    .bytes = undefined,
                };
                @memcpy(entry.bytes[0..packet.len], packet);
                try sim.queue.append(testing.allocator, entry);
            }
        }
    }

    fn step(sim: *Sim) !bool {
        try sim.collect(&sim.a, true);
        try sim.collect(&sim.b, false);

        var next: ?u64 = null;
        for (sim.queue.items) |p| {
            if (next == null or p.at < next.?) next = p.at;
        }
        if (sim.a.association.timeout()) |at| next = if (next) |n| @min(n, at) else at;
        if (sim.b.association.timeout()) |at| next = if (next) |n| @min(n, at) else at;
        const at = next orelse return false;
        sim.now = @max(sim.now, at);

        var i: usize = 0;
        while (i < sim.queue.items.len) {
            if (sim.queue.items[i].at > sim.now) {
                i += 1;
                continue;
            }
            const p = sim.queue.swapRemove(i);
            const to = if (p.to_b) &sim.b else &sim.a;
            try to.association.handlePacket(sim.now, p.bytes[0..p.len]);
        }
        sim.a.association.handleTimeout(sim.now);
        sim.b.association.handleTimeout(sim.now);
        try sim.a.drain();
        try sim.b.drain();
        try expectConsistent(&sim.a.association);
        try expectConsistent(&sim.b.association);
        return true;
    }

    fn runUntil(sim: *Sim, limit_ms: u64, done: *const fn (*Sim) bool) !void {
        const deadline = sim.now + limit_ms * ms;
        while (sim.now < deadline) {
            if (done(sim)) return;
            if (!try sim.step()) break;
        }
        if (!done(sim)) return error.TestTimeout;
    }

    fn connect(sim: *Sim) !void {
        sim.a.association.connect(sim.now);
        sim.b.association.connect(sim.now);
        try sim.runUntil(60_000, struct {
            fn f(s: *Sim) bool {
                return s.a.established and s.b.established;
            }
        }.f);
    }
};

/// The sender's running counts match what its queue holds.
fn expectConsistent(a: *Association) !void {
    const sender = if (a.sender) |*sender| sender else return;
    var retransmits: usize = 0;
    var gap_acked: usize = 0;
    var flight: usize = 0;
    var i: usize = 0;
    while (i < sender.outstanding.len) : (i += 1) {
        const o = sender.outstanding.atPtr(i);
        if (o.state == .retransmit) retransmits += 1;
        if (o.state == .gap_acked) gap_acked += 1;
        if (o.state == .in_flight) flight += o.len;
    }
    try testing.expectEqual(retransmits, sender.retransmits);
    try testing.expectEqual(gap_acked, sender.gap_acked);
    try testing.expectEqual(flight, sender.flight_size);
}

fn payload(buffer: []u8, index: u32, len: usize) []u8 {
    var prng = std.Random.DefaultPrng.init(index);
    const out = buffer[0..len];
    prng.random().bytes(out);
    if (len >= 4) std.mem.writeInt(u32, out[0..4], index, .little);
    return out;
}

const sizes = [_]usize{ 4, 64, 256, 512, 1024, 1131, 1132, 1200, 8192, 65536, 3000 };

/// Sends `count` messages of varied sizes on stream 1 as the window allows,
/// then waits until `expected` deliveries arrive (or everything is acked).
fn transfer(sim: *Sim, count: u32, options: Association.SendOptions) !void {
    var buffer: [65536]u8 = undefined;
    var next: u32 = 0;
    const deadline = sim.now + 600_000 * ms;
    while (sim.now < deadline) {
        while (next < count) {
            const data = payload(&buffer, next, sizes[next % sizes.len]);
            sim.a.association.send(1, 53, data, options) catch |err| switch (err) {
                error.WouldBlock => break,
                else => return err,
            };
            next += 1;
        }
        if (next == count and sim.a.association.sender.?.idle()) break;
        if (!try sim.step()) break;
    }
    try testing.expectEqual(count, next);
    try testing.expect(sim.a.association.sender.?.idle());
    // Let the final SACKs and deliveries settle.
    for (0..50) |_| if (!try sim.step()) break;
}

fn expectIntact(received: []const Received, ordered: bool, count: u32, complete: bool) !void {
    var seen: std.DynamicBitSetUnmanaged = try .initEmpty(testing.allocator, count);
    defer seen.deinit(testing.allocator);
    var last: ?u32 = null;
    var buffer: [65536]u8 = undefined;
    for (received) |r| {
        const index = if (r.data.len >= 4) std.mem.readInt(u32, r.data[0..4], .little) else 0;
        try testing.expect(index < count);
        try testing.expect(!seen.isSet(index));
        seen.set(index);
        try testing.expectEqualSlices(u8, payload(&buffer, index, sizes[index % sizes.len]), r.data);
        if (ordered) {
            if (last) |l| try testing.expect(index > l);
            last = index;
        }
    }
    if (complete) try testing.expectEqual(@as(usize, count), seen.count());
}

test "simultaneous open establishes both sides" {
    var sim: Sim = undefined;
    sim.init(1, .{}, plain);
    defer sim.deinit();
    try sim.connect();
    try testing.expectEqual(Association.State.established, sim.a.association.state);
    try testing.expectEqual(sim.a.association.local_tag, sim.b.association.peer_tag);
    try testing.expectEqual(sim.b.association.local_tag, sim.a.association.peer_tag);
}

test "one side opening alone still connects" {
    var sim: Sim = undefined;
    sim.init(2, .{ .loss = 30 }, plain);
    defer sim.deinit();
    sim.a.association.connect(0);
    try sim.runUntil(120_000, struct {
        fn f(s: *Sim) bool {
            return s.a.established and s.b.established;
        }
    }.f);
}

test "reliable ordered delivery over a hostile link" {
    var sim: Sim = undefined;
    sim.init(3, .{ .loss = 10, .duplicate = 5, .delay_ms = 20, .jitter_ms = 30 }, plain);
    defer sim.deinit();
    try sim.connect();
    try transfer(&sim, 300, .{});
    try expectIntact(sim.b.received.items, true, 300, true);
}

test "reliable unordered delivery over a hostile link" {
    var sim: Sim = undefined;
    sim.init(4, .{ .loss = 10, .duplicate = 5, .delay_ms = 20, .jitter_ms = 30 }, plain);
    defer sim.deinit();
    try sim.connect();
    try transfer(&sim, 300, .{ .unordered = true });
    try expectIntact(sim.b.received.items, false, 300, true);
}

test "unreliable messages never duplicate and release memory" {
    var sim: Sim = undefined;
    sim.init(5, .{ .loss = 15, .duplicate = 5, .delay_ms = 20, .jitter_ms = 30 }, plain);
    defer sim.deinit();
    try sim.connect();
    try transfer(&sim, 300, .{ .unordered = true, .max_retransmits = 0 });
    try expectIntact(sim.b.received.items, false, 300, false);
    try testing.expect(sim.b.received.items.len > 100);
    try testing.expect(sim.b.received.items.len < 300);
    try testing.expectEqual(@as(usize, 0), sim.a.association.sender.?.held);
    try testing.expectEqual(@as(usize, 0), sim.b.association.receiver.?.held);
    try testing.expectEqual(Association.State.established, sim.a.association.state);
}

test "ordered partial reliability keeps order without stalling" {
    var sim: Sim = undefined;
    sim.init(6, .{ .loss = 15, .delay_ms = 20, .jitter_ms = 30 }, plain);
    defer sim.deinit();
    try sim.connect();
    try transfer(&sim, 200, .{ .max_retransmits = 1 });
    try expectIntact(sim.b.received.items, true, 200, false);
    try testing.expectEqual(@as(usize, 0), sim.b.association.receiver.?.held);
}

test "timed partial reliability" {
    var sim: Sim = undefined;
    sim.init(7, .{ .loss = 20, .delay_ms = 50, .jitter_ms = 50 }, plain);
    defer sim.deinit();
    try sim.connect();
    try transfer(&sim, 100, .{ .lifetime_ms = 150 });
    try expectIntact(sim.b.received.items, true, 100, false);
    try testing.expectEqual(@as(usize, 0), sim.a.association.sender.?.held);
}

test "TSN wraparound" {
    var sim: Sim = undefined;
    sim.init(8, .{ .loss = 5, .jitter_ms = 10 }, plain);
    defer sim.deinit();
    sim.a.association.connect(0);
    sim.b.association.connect(0);
    sim.a.association.local_initial_tsn = 0xFFFF_FF00;
    sim.b.association.local_initial_tsn = 0xFFFF_FFF0;
    try sim.runUntil(60_000, struct {
        fn f(s: *Sim) bool {
            return s.a.established and s.b.established;
        }
    }.f);
    try transfer(&sim, 200, .{});
    try expectIntact(sim.b.received.items, true, 200, true);
    try testing.expect(sim.a.association.sender.?.next_tsn < 0xFFFF_FF00);
}

test "stream reset completes in both directions" {
    var sim: Sim = undefined;
    sim.init(9, .{ .loss = 10, .jitter_ms = 10 }, plain);
    defer sim.deinit();
    try sim.connect();
    try sim.a.association.send(1, 53, "last before close", .{});
    try sim.a.association.resetStream(1);
    try sim.runUntil(60_000, struct {
        fn f(s: *Sim) bool {
            return s.a.outgoing_resets == 1 and s.b.incoming_resets == 1;
        }
    }.f);
    try testing.expectEqual(@as(usize, 1), sim.b.received.items.len);

    try sim.a.association.send(1, 53, "after", .{});
    try sim.runUntil(60_000, struct {
        fn f(s: *Sim) bool {
            return s.b.received.items.len == 2;
        }
    }.f);
}

test "graceful shutdown delivers queued data first" {
    var sim: Sim = undefined;
    sim.init(10, .{ .loss = 10, .jitter_ms = 10 }, plain);
    defer sim.deinit();
    try sim.connect();
    var buffer: [65536]u8 = undefined;
    for (0..20) |i| try sim.a.association.send(1, 53, payload(&buffer, @intCast(i), sizes[i % sizes.len]), .{});
    sim.a.association.shutdown();
    try sim.runUntil(120_000, struct {
        fn f(s: *Sim) bool {
            return s.a.closed != null and s.b.closed != null;
        }
    }.f);
    try testing.expectEqual(Association.CloseReason.shutdown, sim.a.closed.?);
    try testing.expectEqual(Association.CloseReason.shutdown, sim.b.closed.?);
    try expectIntact(sim.b.received.items, true, 20, true);
}

test "abort closes the peer" {
    var sim: Sim = undefined;
    sim.init(11, .{}, plain);
    defer sim.deinit();
    try sim.connect();
    sim.a.association.abort();
    try sim.runUntil(10_000, struct {
        fn f(s: *Sim) bool {
            return s.b.closed != null;
        }
    }.f);
    try testing.expectEqual(Association.CloseReason.aborted, sim.b.closed.?);
}

test "dead peer times out" {
    var sim: Sim = undefined;
    sim.init(12, .{}, .{ .interleaving = false, .timing = .{ .rto_max_ms = 1000 } });
    defer sim.deinit();
    try sim.connect();
    try sim.a.association.send(1, 53, "into the void", .{});
    sim.link.loss = 100;
    try sim.runUntil(600_000, struct {
        fn f(s: *Sim) bool {
            return s.a.closed != null;
        }
    }.f);
    try testing.expectEqual(Association.CloseReason.timeout, sim.a.closed.?);
}

test "send buffer applies backpressure instead of dropping" {
    var sim: Sim = undefined;
    sim.init(13, .{}, .{ .interleaving = false, .send_buffer = 64 * 1024 });
    defer sim.deinit();
    try sim.connect();
    var buffer: [1024]u8 = undefined;
    var accepted: usize = 0;
    while (true) : (accepted += 1) {
        sim.a.association.send(1, 53, payload(&buffer, @intCast(accepted), 1024), .{}) catch |err| {
            try testing.expectEqual(error.WouldBlock, err);
            break;
        };
    }
    // A lone stream gets three quarters of the buffer, bookkeeping included.
    const expected = Association.largestAdmissible(64 * 1024) / Association.sendCost(1024);
    try testing.expectEqual(expected, accepted);
    const Expected = struct {
        var count: usize = undefined;
        fn f(s: *Sim) bool {
            return s.b.received.items.len == count;
        }
    };
    Expected.count = expected;
    try sim.runUntil(60_000, Expected.f);
}

test "a stream with a backlog leaves room for the others" {
    var sim: Sim = undefined;
    sim.init(31, .{}, .{ .send_buffer = 64 * 1024 });
    defer sim.deinit();
    try sim.connect();
    var buffer: [1024]u8 = undefined;
    while (true) sim.a.association.send(1, 53, &buffer, .{}) catch break;
    // The busy stream is refused, but others still have a quarter between them.
    var others: usize = 0;
    while (true) : (others += 1) sim.a.association.send(3 + 2 * @as(u16, @intCast(others % 4)), 53, &buffer, .{}) catch break;
    try testing.expect(others >= 4);
    try testing.expect(sim.a.association.sendCharged() <= 64 * 1024);
    // A message whose bookkeeping costs more than its payload is charged for both.
    try testing.expect(Association.sendCost(1) > 64);
}

test "admission keeps a quarter free for streams with less queued" {
    const limit = 1000;
    try testing.expect(Association.admitsSend(limit, 0, 0, 750));
    try testing.expect(!Association.admitsSend(limit, 0, 0, 751));
    try testing.expect(!Association.admitsSend(limit, 700, 700, 100));
    try testing.expect(Association.admitsSend(limit, 700, 0, 100));
    try testing.expect(!Association.admitsSend(limit, 950, 0, 100));
    try testing.expect(!Association.admitsSend(limit, 1001, 0, 0));
    try testing.expectEqual(@as(usize, 750), Association.largestAdmissible(limit));
}

test "survives garbage with valid checksums" {
    var sim: Sim = undefined;
    sim.init(14, .{}, plain);
    defer sim.deinit();
    try sim.connect();
    const tag = sim.b.association.local_tag;
    var prng = std.Random.DefaultPrng.init(15);
    const r = prng.random();
    var buffer: [512]u8 = undefined;
    for (0..20_000) |_| {
        const len = 16 + r.uintLessThan(usize, buffer.len - 16);
        r.bytes(buffer[0..len]);
        std.mem.writeInt(u16, buffer[0..2], 5000, .big);
        std.mem.writeInt(u16, buffer[2..4], 5000, .big);
        std.mem.writeInt(u32, buffer[4..8], tag, .big);
        const kinds = [_]u8{ 0, 3, 4, 5, 7, 10, 130, 192, 6, 1, 2 };
        buffer[12] = kinds[r.uintLessThan(usize, kinds.len)];
        std.mem.writeInt(u16, buffer[14..16], @intCast(@min(len - 12, 4 + r.uintLessThan(usize, 64))), .big);
        std.mem.writeInt(u32, buffer[8..12], chunk.checksum(buffer[0..len]), .little);
        try sim.b.association.handlePacket(sim.now, buffer[0..len]);
        _ = try sim.step();
        if (sim.b.closed != null) break;
    }
}

test "many seeds, mixed reliability, harsh link" {
    for (100..140) |seed| {
        var sim: Sim = undefined;
        sim.init(seed, .{ .loss = 20, .duplicate = 10, .delay_ms = 15, .jitter_ms = 40 }, plain);
        defer sim.deinit();
        try sim.connect();
        const options: Association.SendOptions = switch (seed % 4) {
            0 => .{},
            1 => .{ .unordered = true },
            2 => .{ .unordered = true, .max_retransmits = 0 },
            else => .{ .max_retransmits = 2 },
        };
        try transfer(&sim, 60, options);
        const reliable = options.max_retransmits == null;
        expectIntact(sim.b.received.items, !options.unordered, 60, reliable) catch |err| {
            std.debug.print("seed {d} failed\n", .{seed});
            return err;
        };
        try testing.expectEqual(@as(usize, 0), sim.a.association.sender.?.held);
    }
}

/// Feeds `e` one packet from its peer, carrying what `build` writes.
fn inject(e: *Endpoint, build: *const fn (*chunk.Writer, *Association) void) !void {
    var buffer: [256]u8 = undefined;
    var w: chunk.Writer = .init(&buffer, .{ .source_port = 5000, .destination_port = 5000, .verification_tag = e.association.local_tag });
    build(&w, &e.association);
    try e.association.handlePacket(e.association.now, w.finish());
}

/// A whole message on stream 1, `offset` TSNs past the cumulative ack.
fn injectData(comptime offset: u32, comptime ssn: u16, comptime text: []const u8) *const fn (*chunk.Writer, *Association) void {
    return struct {
        fn f(w: *chunk.Writer, a: *Association) void {
            const v = w.chunk(.data, 3, 12 + text.len).?;
            std.mem.writeInt(u32, v[0..4], a.receiver.?.cumulative_tsn +% offset, .big);
            std.mem.writeInt(u16, v[4..6], 1, .big);
            std.mem.writeInt(u16, v[6..8], ssn, .big);
            std.mem.writeInt(u32, v[8..12], 53, .big);
            @memcpy(v[12..], text);
        }
    }.f;
}

test "DATA before the handshake completes is ignored" {
    var prng = std.Random.DefaultPrng.init(1);
    var a: Association = undefined;
    a.init(testing.allocator, prng.random(), .{}, mtu);
    defer a.deinit();
    a.connect(0);
    var buffer: [128]u8 = undefined;
    var w: chunk.Writer = .init(&buffer, .{ .source_port = 5000, .destination_port = 5000, .verification_tag = a.local_tag });
    @memset(w.chunk(.data, 3, 13).?, 0);
    try a.handlePacket(1, w.finish());
    try testing.expect(a.receiver == null);
}

test "a deferred reset delivers every replayed message" {
    var sim: Sim = undefined;
    sim.init(1, .{}, plain);
    defer sim.deinit();
    try sim.connect();
    const b = &sim.b;
    try inject(b, struct {
        fn f(w: *chunk.Writer, a: *Association) void {
            const v = w.chunk(.reconfig, 0, 20).?;
            std.mem.writeInt(u16, v[0..2], 13, .big);
            std.mem.writeInt(u16, v[2..4], 18, .big);
            std.mem.writeInt(u32, v[4..8], a.peer_request_seq, .big);
            std.mem.writeInt(u32, v[8..12], 0, .big);
            std.mem.writeInt(u32, v[12..16], a.receiver.?.cumulative_tsn +% 1, .big);
            std.mem.writeInt(u16, v[16..18], 1, .big);
            v[18] = 0;
            v[19] = 0;
        }
    }.f);
    try inject(b, injectData(2, 0, "new0"));
    try b.drain();
    try inject(b, injectData(1, 0, "old"));
    try b.drain();
    try inject(b, injectData(1, 1, "new1"));
    try b.drain();

    try testing.expectEqual(@as(usize, 3), b.received.items.len);
    try testing.expectEqualStrings("old", b.received.items[0].data);
    try testing.expectEqualStrings("new0", b.received.items[1].data);
    try testing.expectEqualStrings("new1", b.received.items[2].data);
    try testing.expectEqual(@as(usize, 1), b.incoming_resets);
}

test "DATA on an unnegotiated stream is acknowledged" {
    var sim: Sim = undefined;
    sim.init(2, .{}, plain);
    defer sim.deinit();
    try sim.connect();
    const b = &sim.b;
    const before_cum = b.association.receiver.?.cumulative_tsn;
    try inject(b, struct {
        fn f(w: *chunk.Writer, a: *Association) void {
            const v = w.chunk(.data, 3, 13).?;
            std.mem.writeInt(u32, v[0..4], a.receiver.?.cumulative_tsn +% 1, .big);
            std.mem.writeInt(u16, v[4..6], a.inbound_streams, .big);
            std.mem.writeInt(u16, v[6..8], 0, .big);
            std.mem.writeInt(u32, v[8..12], 53, .big);
            v[12] = 'x';
        }
    }.f);
    try b.drain();
    try testing.expectEqual(before_cum +% 1, b.association.receiver.?.cumulative_tsn);
    try testing.expectEqual(@as(usize, 0), b.received.items.len);
}

test "zero checksums are sent only to a peer that announced them" {
    for ([_]bool{ true, false }) |b_accepts| {
        var sim: Sim = undefined;
        sim.init(3, .{}, plain);
        defer sim.deinit();
        sim.b.association.config.zero_checksum = b_accepts;
        try sim.connect();
        try testing.expectEqual(b_accepts, sim.a.association.zero_checksum);

        try sim.a.association.send(1, 53, "data", .{});
        var buffer: [mtu]u8 = undefined;
        const packet = sim.a.association.pollPacket(sim.now, &buffer).?;
        const unchecked = std.mem.readInt(u32, packet[8..12], .little) == 0;
        try testing.expectEqual(b_accepts, unchecked);
        try sim.b.association.handlePacket(sim.now, packet);
        try sim.b.drain();
        try testing.expectEqual(@as(usize, 1), sim.b.received.items.len);
    }
}

const interleaved: Association.Config = .{ .interleaving = true };
const plain: Association.Config = .{ .interleaving = false };

test "I-DATA is used only when both sides offer it" {
    for ([_][2]bool{ .{ true, true }, .{ true, false }, .{ false, true } }) |offers| {
        var sim: Sim = undefined;
        sim.init(20, .{}, .{});
        defer sim.deinit();
        sim.a.association.config.interleaving = offers[0];
        sim.b.association.config.interleaving = offers[1];
        try sim.connect();
        const both = offers[0] and offers[1];
        try testing.expectEqual(both, sim.a.association.interleaving);
        try testing.expectEqual(both, sim.b.association.interleaving);
        try transfer(&sim, 40, .{});
        try expectIntact(sim.b.received.items, true, 40, true);
    }
}

test "I-DATA delivers every reliability mode over a hostile link" {
    for (200..230) |seed| {
        var sim: Sim = undefined;
        sim.init(seed, .{ .loss = 20, .duplicate = 10, .delay_ms = 15, .jitter_ms = 40 }, interleaved);
        defer sim.deinit();
        try sim.connect();
        try testing.expect(sim.a.association.interleaving);
        const options: Association.SendOptions = switch (seed % 5) {
            0 => .{},
            1 => .{ .unordered = true },
            2 => .{ .unordered = true, .max_retransmits = 0 },
            3 => .{ .max_retransmits = 2 },
            else => .{ .lifetime_ms = 100 },
        };
        try transfer(&sim, 60, options);
        const reliable = options.max_retransmits == null and options.lifetime_ms == null;
        expectIntact(sim.b.received.items, !options.unordered, 60, reliable) catch |err| {
            std.debug.print("seed {d} failed\n", .{seed});
            return err;
        };
        try testing.expectEqual(@as(usize, 0), sim.a.association.sender.?.held);
        try testing.expectEqual(@as(usize, 0), sim.b.association.receiver.?.held);
        try testing.expectEqual(@as(usize, 0), sim.b.association.receiver.?.partials.count());
    }
}

/// Bytes of a large message on stream 1 still waiting to be cut into chunks
/// when a small message queued after it on stream 3 is delivered.
fn unsentWhenSmallArrives(config: Association.Config) !usize {
    var sim: Sim = undefined;
    sim.init(21, .{ .delay_ms = 5 }, config);
    defer sim.deinit();
    try sim.connect();
    const large = try testing.allocator.alloc(u8, 200 * 1024);
    defer testing.allocator.free(large);
    @memset(large, 'L');
    try sim.a.association.send(1, 53, large, .{});
    _ = try sim.step();
    try sim.a.association.send(3, 53, "small", .{});
    const deadline = sim.now + 10_000 * ms;
    outer: while (sim.now < deadline) {
        for (sim.b.received.items) |r| if (r.stream == 3) break :outer;
        _ = try sim.step();
    } else return error.TestTimeout;
    const pending = sim.a.association.sender.?.streams.getPtr(1).?.current orelse return 0;
    return pending.data.len - pending.sent;
}

test "with I-DATA a small message overtakes a large one on another stream" {
    try testing.expectEqual(@as(usize, 0), try unsentWhenSmallArrives(plain));
    try testing.expect(try unsentWhenSmallArrives(interleaved) > 150 * 1024);
}

test "I-DATA keeps each stream in order while streams interleave" {
    var sim: Sim = undefined;
    sim.init(22, .{ .loss = 10, .duplicate = 5, .delay_ms = 10, .jitter_ms = 20 }, interleaved);
    defer sim.deinit();
    try sim.connect();
    var buffer: [65536]u8 = undefined;
    var sent: [2]u32 = .{ 0, 0 };
    const count = 80;
    const deadline = sim.now + 600_000 * ms;
    while (sim.now < deadline and (sent[0] < count or sent[1] < count or !sim.a.association.sender.?.idle())) {
        for ([_]u16{ 1, 3 }, 0..) |stream, side| {
            while (sent[side] < count) {
                const size: usize = if (side == 0) 20_000 + sent[side] * 7 else 50 + sent[side];
                sim.a.association.send(stream, 53, payload(&buffer, sent[side], size), .{}) catch break;
                sent[side] += 1;
            }
        }
        if (!try sim.step()) break;
    }
    for (0..50) |_| if (!try sim.step()) break;
    var next: [2]u32 = .{ 0, 0 };
    for (sim.b.received.items) |r| {
        const side: usize = if (r.stream == 1) 0 else 1;
        const size: usize = if (side == 0) 20_000 + next[side] * 7 else 50 + next[side];
        try testing.expectEqualSlices(u8, payload(&buffer, next[side], size), r.data);
        next[side] += 1;
    }
    try testing.expectEqual([2]u32{ count, count }, next);
}

test "I-DATA message identifiers wrap around" {
    var sim: Sim = undefined;
    sim.init(23, .{ .loss = 5, .jitter_ms = 10 }, interleaved);
    defer sim.deinit();
    try sim.connect();
    try sim.a.association.send(1, 53, "first", .{});
    try sim.runUntil(10_000, struct {
        fn f(s: *Sim) bool {
            return s.b.received.items.len == 1;
        }
    }.f);
    testing.allocator.free(sim.b.received.pop().?.data);
    sim.a.association.sender.?.streams.getPtr(1).?.next_ordered = 0xFFFF_FFF0;
    sim.b.association.receiver.?.streams.getPtr(1).?.next_mid = 0xFFFF_FFF0;
    try transfer(&sim, 100, .{});
    try expectIntact(sim.b.received.items, true, 100, true);
    try testing.expect(sim.a.association.sender.?.streams.getPtr(1).?.next_ordered < 0x100);
}

test "I-DATA stream reset restarts message identifiers" {
    var sim: Sim = undefined;
    sim.init(24, .{ .loss = 10, .jitter_ms = 10 }, interleaved);
    defer sim.deinit();
    try sim.connect();
    var buffer: [65536]u8 = undefined;
    try sim.a.association.send(1, 53, payload(&buffer, 0, 30_000), .{});
    try sim.a.association.send(1, 53, payload(&buffer, 1, 10), .{ .unordered = true });
    try sim.a.association.resetStream(1);
    try sim.runUntil(60_000, struct {
        fn f(s: *Sim) bool {
            return s.a.outgoing_resets == 1 and s.b.incoming_resets == 1;
        }
    }.f);
    try testing.expectEqual(@as(usize, 2), sim.b.received.items.len);
    try sim.a.association.send(1, 53, "after", .{});
    try sim.runUntil(60_000, struct {
        fn f(s: *Sim) bool {
            return s.b.received.items.len == 3;
        }
    }.f);
    try testing.expectEqualStrings("after", sim.b.received.items[2].data);
}

/// An I-DATA fragment of MID 0 on stream 1 whose TSN is `fsn` past the next expected one.
fn injectIData(comptime fsn: u32, comptime flags: u8, comptime text: []const u8) *const fn (*chunk.Writer, *Association) void {
    return struct {
        fn f(w: *chunk.Writer, a: *Association) void {
            const v = w.chunk(.idata, flags, 16 + text.len).?;
            std.mem.writeInt(u32, v[0..4], a.receiver.?.cumulative_tsn +% 1 +% fsn, .big);
            std.mem.writeInt(u16, v[4..6], 1, .big);
            @memset(v[6..8], 0);
            std.mem.writeInt(u32, v[8..12], 0, .big);
            std.mem.writeInt(u32, v[12..16], if (flags & 2 != 0) 53 else fsn, .big);
            @memcpy(v[16..], text);
        }
    }.f;
}

test "I-DATA rejects the chunk type it replaces and inconsistent fragments" {
    {
        var sim: Sim = undefined;
        sim.init(25, .{}, interleaved);
        defer sim.deinit();
        try sim.connect();
        try inject(&sim.b, injectData(1, 0, "plain DATA"));
        try sim.b.drain();
        try testing.expectEqual(Association.CloseReason.protocol_error, sim.b.closed.?);
    }
    {
        var sim: Sim = undefined;
        sim.init(26, .{}, plain);
        defer sim.deinit();
        try sim.connect();
        try inject(&sim.b, injectIData(0, 3, "unexpected"));
        try sim.b.drain();
        try testing.expectEqual(Association.CloseReason.protocol_error, sim.b.closed.?);
    }
    {
        var sim: Sim = undefined;
        sim.init(27, .{}, interleaved);
        defer sim.deinit();
        try sim.connect();
        try inject(&sim.b, injectIData(0, 2, "begin"));
        try inject(&sim.b, injectIData(3, 1, "end at 3"));
        try sim.b.drain();
        try testing.expect(sim.b.closed == null);
        try inject(&sim.b, injectIData(1, 1, "end at 1"));
        try sim.b.drain();
        try testing.expectEqual(Association.CloseReason.protocol_error, sim.b.closed.?);
    }
}

test "I-DATA fragments arriving out of order reassemble" {
    var sim: Sim = undefined;
    sim.init(28, .{}, interleaved);
    defer sim.deinit();
    try sim.connect();
    try inject(&sim.b, injectIData(2, 1, "c"));
    try inject(&sim.b, injectIData(1, 0, "b"));
    try sim.b.drain();
    try testing.expectEqual(@as(usize, 0), sim.b.received.items.len);
    try inject(&sim.b, injectIData(0, 2, "a"));
    try sim.b.drain();
    try testing.expectEqual(@as(usize, 1), sim.b.received.items.len);
    try testing.expectEqualStrings("abc", sim.b.received.items[0].data);
    try testing.expectEqual(@as(usize, 0), sim.b.association.receiver.?.held);
}

test "I-DATA completes large messages started on many streams at once" {
    var sim: Sim = undefined;
    sim.init(29, .{ .loss = 5, .delay_ms = 10, .jitter_ms = 10 }, interleaved);
    defer sim.deinit();
    try sim.connect();
    const streams = [_]u16{ 1, 3, 5, 7, 9, 11, 13, 15 };
    const large = try testing.allocator.alloc(u8, 256 * 1024);
    defer testing.allocator.free(large);
    var sent: usize = 0;
    var round: usize = 0;
    const deadline = sim.now + 600_000 * ms;
    while (sim.b.received.items.len < 2 * streams.len) : (round += 1) {
        if (sim.now >= deadline) return error.TestTimeout;
        while (sent < 2 * streams.len) {
            @memset(large, @truncate(sent));
            sim.a.association.send(streams[sent % streams.len], 53, large, .{}) catch break;
            sent += 1;
        }
        if (!try sim.step()) break;
    }
    for (sim.b.received.items) |r| {
        try testing.expectEqual(@as(usize, 256 * 1024), r.data.len);
        try testing.expect(std.mem.allEqual(u8, r.data, r.data[0]));
    }
    try testing.expectEqual(@as(usize, 0), sim.b.association.receiver.?.partials.count());
}

/// Two associations wired back to back with no loss, for injecting chunks.
const Pair = struct {
    a: Association,
    b: Association,
    cookie: [256]u8 = undefined,
    cookie_len: usize = 0,

    fn init(p: *Pair, seed: u64, config: Association.Config) !void {
        var prng = std.Random.DefaultPrng.init(seed);
        p.* = .{ .a = undefined, .b = undefined };
        p.a.init(testing.allocator, prng.random(), config, mtu);
        p.b.init(testing.allocator, prng.random(), config, mtu);
        p.a.connect(0);
        p.b.connect(0);
        try p.exchange(0);
        try testing.expect(p.a.state == .established and p.b.state == .established);
    }

    fn deinit(p: *Pair) void {
        p.a.deinit();
        p.b.deinit();
    }

    fn exchange(p: *Pair, now: u64) !void {
        var buffer: [mtu]u8 = undefined;
        for (0..50) |_| {
            var moved = false;
            while (p.a.pollPacket(now, &buffer)) |packet| {
                moved = true;
                try p.b.handlePacket(now, packet);
            }
            while (p.b.pollPacket(now, &buffer)) |packet| {
                moved = true;
                p.keepCookie(packet);
                try p.a.handlePacket(now, packet);
            }
            if (!moved) break;
        }
    }

    /// Keeps the state cookie b hands out, for replaying.
    fn keepCookie(p: *Pair, packet: []const u8) void {
        var chunks: chunk.Iterator = .{ .bytes = packet[chunk.common_header_len..] };
        while (chunks.next() catch return) |c| {
            if (c.type != .init_ack) continue;
            const cookie = (chunk.Init.parse(c) catch return).cookie orelse return;
            @memcpy(p.cookie[0..cookie.len], cookie);
            p.cookie_len = cookie.len;
        }
    }

    fn count(association: *Association, kind: std.meta.Tag(Association.Event)) usize {
        var n: usize = 0;
        while (association.pollEvent(std.math.maxInt(usize))) |event| n += @intFromBool(event == kind);
        return n;
    }
};

fn injectChunk(to: *Association, now: u64, kind: chunk.Type, value: []const u8) !void {
    var buffer: [512]u8 = undefined;
    var w: chunk.Writer = .init(&buffer, .{ .source_port = 5000, .destination_port = 5000, .verification_tag = to.local_tag });
    @memcpy(w.chunk(kind, 0, value.len).?, value);
    try to.handlePacket(now, w.finish());
}

/// An outgoing SSN reset request parameter for `streams`, in a RE-CONFIG chunk.
fn resetRequest(buffer: []u8, seq: u32, last_tsn: u32, streams: []const u16) []const u8 {
    const len = 16 + 2 * streams.len;
    std.mem.writeInt(u16, buffer[0..2], 13, .big);
    std.mem.writeInt(u16, buffer[2..4], @intCast(len), .big);
    std.mem.writeInt(u32, buffer[4..8], seq, .big);
    std.mem.writeInt(u32, buffer[8..12], 0, .big);
    std.mem.writeInt(u32, buffer[12..16], last_tsn, .big);
    for (streams, 0..) |id, i| std.mem.writeInt(u16, buffer[16 + 2 * i ..][0..2], id, .big);
    return buffer[0..std.mem.alignForward(usize, len, 4)];
}

test "a replayed COOKIE ECHO revives neither a closing nor an aborted association" {
    var p: Pair = undefined;
    try p.init(41, .{});
    defer p.deinit();
    try testing.expect(p.cookie_len > 0);
    _ = Pair.count(&p.b, .established);

    p.b.shutdown();
    const closing = p.b.state;
    try injectChunk(&p.b, 5 * ms, .cookie_echo, p.cookie[0..p.cookie_len]);
    try testing.expectEqual(closing, p.b.state);
    p.b.abort();
    try injectChunk(&p.b, 6 * ms, .cookie_echo, p.cookie[0..p.cookie_len]);
    try testing.expectEqual(Association.State.closed, p.b.state);
    try testing.expectEqual(@as(usize, 0), Pair.count(&p.b, .established));
}

test "a FORWARD-TSN that completes a deferred stream reset reports it" {
    var p: Pair = undefined;
    try p.init(42, .{ .interleaving = false });
    defer p.deinit();
    _ = Pair.count(&p.b, .incoming_reset);

    const cum = p.b.receiver.?.cumulative_tsn;
    var buffer: [32]u8 = undefined;
    try injectChunk(&p.b, ms, .reconfig, resetRequest(&buffer, p.b.peer_request_seq, cum +% 2, &.{1}));
    try testing.expect(!p.b.receiver.?.deferredResetDone());
    var forward: [4]u8 = undefined;
    std.mem.writeInt(u32, &forward, cum +% 2, .big);
    try injectChunk(&p.b, 2 * ms, .forward_tsn, &forward);
    try testing.expectEqual(@as(usize, 1), Pair.count(&p.b, .incoming_reset));
}

test "stream resets wait while too many are unread, and only name real streams" {
    var p: Pair = undefined;
    try p.init(43, .{ .interleaving = false });
    defer p.deinit();
    _ = Pair.count(&p.b, .incoming_reset);

    var streams: [64]u16 = undefined;
    for (&streams, 0..) |*id, i| id.* = @intCast(i);
    var buffer: [256]u8 = undefined;
    for (0..20) |_| {
        const cum = p.b.receiver.?.cumulative_tsn;
        try injectChunk(&p.b, ms, .reconfig, resetRequest(&buffer, p.b.peer_request_seq, cum, &streams));
    }
    try testing.expect(p.b.queued_resets <= 256);
    try testing.expectEqual(p.b.queued_resets, Pair.count(&p.b, .incoming_reset));

    const cum = p.b.receiver.?.cumulative_tsn;
    try injectChunk(&p.b, ms, .reconfig, resetRequest(&buffer, p.b.peer_request_seq, cum, &.{ 5, 5, 60000 }));
    try testing.expectEqual(@as(usize, 1), Pair.count(&p.b, .incoming_reset));
}

/// The RE-CONFIG responses in the packets `from` sends next, as sequence
/// number and result.
fn reconfigResponses(from: *Association, now: u64, out: [][2]u32) !usize {
    var buffer: [mtu]u8 = undefined;
    var n: usize = 0;
    while (from.pollPacket(now, &buffer)) |packet| {
        var chunks: chunk.Iterator = .{ .bytes = packet[chunk.common_header_len..] };
        while (try chunks.next()) |c| {
            if (c.type != .reconfig) continue;
            var params: chunk.ParameterIterator = .{ .bytes = c.value };
            while (try params.next()) |param| {
                const kind, const value = param;
                if (kind != .reconfig_response) continue;
                out[n] = .{ std.mem.readInt(u32, value[0..4], .big), std.mem.readInt(u32, value[4..8], .big) };
                n += 1;
            }
        }
    }
    return n;
}

test "both requests in a RE-CONFIG chunk are answered, again when retransmitted" {
    var p: Pair = undefined;
    try p.init(47, .{ .interleaving = false });
    defer p.deinit();
    const seq = p.b.peer_request_seq;
    var buffer: [64]u8 = undefined;
    const outgoing = resetRequest(&buffer, seq, p.b.receiver.?.cumulative_tsn, &.{1});
    std.mem.writeInt(u16, buffer[outgoing.len..][0..2], 14, .big);
    std.mem.writeInt(u16, buffer[outgoing.len + 2 ..][0..2], 8, .big);
    std.mem.writeInt(u32, buffer[outgoing.len + 4 ..][0..4], seq +% 1, .big);
    const both = buffer[0 .. outgoing.len + 8];

    var responses: [4][2]u32 = undefined;
    const success = @backingInt(chunk.ReconfigResult.success_performed);
    const denied = @backingInt(chunk.ReconfigResult.denied);
    for (0..2) |round| {
        try injectChunk(&p.b, ms * (round + 1), .reconfig, both);
        try testing.expectEqual(2, try reconfigResponses(&p.b, ms * (round + 1), &responses));
        try testing.expectEqual([2]u32{ seq, success }, responses[0]);
        try testing.expectEqual([2]u32{ seq +% 1, denied }, responses[1]);
    }
    try testing.expectEqual(1, Pair.count(&p.b, .incoming_reset));

    // A request far out of sequence is refused without disturbing the answers kept.
    var stray: [8]u8 = undefined;
    std.mem.writeInt(u16, stray[0..2], 14, .big);
    std.mem.writeInt(u16, stray[2..4], 8, .big);
    std.mem.writeInt(u32, stray[4..8], seq +% 100, .big);
    try injectChunk(&p.b, 3 * ms, .reconfig, &stray);
    try testing.expectEqual(1, try reconfigResponses(&p.b, 3 * ms, &responses));
    try testing.expectEqual([2]u32{ seq +% 100, @backingInt(chunk.ReconfigResult.bad_sequence) }, responses[0]);
    try injectChunk(&p.b, 4 * ms, .reconfig, both);
    try testing.expectEqual(2, try reconfigResponses(&p.b, 4 * ms, &responses));
    try testing.expectEqual([2]u32{ seq, success }, responses[0]);
    try testing.expectEqual([2]u32{ seq +% 1, denied }, responses[1]);
}

test "a FORWARD-TSN still moves the receiver on after our SHUTDOWN" {
    var p: Pair = undefined;
    try p.init(48, .{ .interleaving = false });
    defer p.deinit();
    p.a.shutdown();
    try testing.expectEqual(.shutdown_sent, p.a.state);
    const cum = p.a.receiver.?.cumulative_tsn;
    var forward: [4]u8 = undefined;
    std.mem.writeInt(u32, &forward, cum +% 1, .big);
    try injectChunk(&p.a, ms, .forward_tsn, &forward);
    try testing.expectEqual(cum +% 1, p.a.receiver.?.cumulative_tsn);
}

fn injectSack(to: *Association, now: u64, cum: u32, gaps: []const [2]u16) !void {
    var value: [12 + 4 * 8]u8 = undefined;
    std.mem.writeInt(u32, value[0..4], cum, .big);
    std.mem.writeInt(u32, value[4..8], 1 << 20, .big);
    std.mem.writeInt(u16, value[8..10], @intCast(gaps.len), .big);
    std.mem.writeInt(u16, value[10..12], 0, .big);
    for (gaps, 0..) |g, i| {
        std.mem.writeInt(u16, value[12 + i * 4 ..][0..2], g[0], .big);
        std.mem.writeInt(u16, value[14 + i * 4 ..][0..2], g[1], .big);
    }
    try injectChunk(to, now, .sack, value[0 .. 12 + gaps.len * 4]);
}

test "a SACK overtaken by a newer one, or a SHUTDOWN, retransmits nothing at once" {
    var p: Pair = undefined;
    try p.init(45, .{});
    defer p.deinit();
    var buffer: [mtu]u8 = undefined;
    for (0..4) |_| try p.a.send(1, 53, "x", .{});
    while (p.a.pollPacket(1, &buffer)) |_| {}
    const sender = &p.a.sender.?;
    const cum = sender.cumulative_ack;
    const flight = sender.flight_size;

    try injectSack(&p.a, 2, cum, &.{.{ 2, 3 }});
    try testing.expectEqual(2, sender.gap_acked);
    try injectSack(&p.a, 3, cum, &.{});
    try testing.expectEqual(0, sender.retransmits);
    try testing.expectEqual(0, sender.gap_acked);
    try testing.expectEqual(flight, sender.flight_size);
    try testing.expect(sender.t3_at != null);

    try injectSack(&p.a, 4, cum, &.{.{ 2, 3 }});
    var shutdown: [4]u8 = undefined;
    std.mem.writeInt(u32, &shutdown, cum, .big);
    try injectChunk(&p.a, 5, .shutdown, &shutdown);
    try testing.expectEqual(2, sender.gap_acked);
    try testing.expectEqual(0, sender.retransmits);
}

test "a peer flipping a gap on and off cannot overflow the miss count" {
    var p: Pair = undefined;
    try p.init(49, .{});
    defer p.deinit();
    var buffer: [mtu]u8 = undefined;
    for (0..4) |_| try p.a.send(1, 53, "x", .{});
    while (p.a.pollPacket(1, &buffer)) |_| {}
    const sender = &p.a.sender.?;
    const cum = sender.cumulative_ack;
    const flight = sender.flight_size;
    for (0..300) |_| {
        try injectSack(&p.a, 2, cum, &.{.{ 2, 3 }});
        try injectSack(&p.a, 2, cum, &.{});
    }
    // Only the chunk the gaps really report missing is sent again.
    try testing.expectEqual(1, sender.retransmits);
    try testing.expectEqual(flight - sender.outstanding.at(0).len, sender.flight_size);
}

test "abandoning a message cut short frees what the receiver holds of it" {
    for ([_]bool{ true, false }) |interleaving| {
        var p: Pair = undefined;
        try p.init(46, .{ .interleaving = interleaving });
        defer p.deinit();
        var buffer: [mtu]u8 = undefined;
        const big: [32 * 1024]u8 = @splat(7);
        try p.a.send(1, 53, &big, .{ .max_retransmits = 0 });
        // b gets the first chunks but its SACKs are lost, so T3 abandons them
        // although b holds every chunk that was sent.
        while (p.a.pollPacket(1, &buffer)) |packet| try p.b.handlePacket(1, packet);
        try testing.expect(p.b.receiver.?.held > 0);
        while (p.b.pollPacket(1, &buffer)) |_| {}
        const later = 10_000 * ms;
        p.a.handleTimeout(later);
        try p.exchange(later);
        try testing.expectEqual(0, p.b.receiver.?.held);
        try testing.expectEqual(0, p.b.receiver.?.partials.count());
    }
}

test "abandoning many partially reliable messages at once stays linear" {
    var p: Pair = undefined;
    try p.init(44, .{ .interleaving = false });
    defer p.deinit();
    var buffer: [mtu]u8 = undefined;
    while (true) p.a.send(1, 53, "x", .{ .max_retransmits = 0 }) catch break;
    while (p.a.pollPacket(1, &buffer)) |_| {}
    const sender = &p.a.sender.?;
    const outstanding: u16 = @intCast(sender.outstanding.len);
    try testing.expect(outstanding > 5000);
    const cum = sender.cumulative_ack;

    const start = std.Io.Timestamp.now(testing.io, .awake);
    // Three reports missing everything below the top chunk abandon them all.
    for (0..3) |i| try injectSack(&p.a, 2 + i, cum, &.{.{ outstanding - 2, outstanding - 2 + @as(u16, @intCast(i)) }});
    const elapsed = start.durationTo(std.Io.Timestamp.now(testing.io, .awake));
    try testing.expect(elapsed.nanoseconds < 300 * ms);
    try testing.expect(sender.advanced_ack -% sender.cumulative_ack >= outstanding - 3);
}
