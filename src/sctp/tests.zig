//! Two associations over a seeded, lossy, reordering, duplicating link.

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
    var flight: usize = 0;
    var i: usize = 0;
    while (i < sender.outstanding.len) : (i += 1) {
        const o = sender.outstanding.atPtr(i);
        if (o.state == .retransmit) retransmits += 1;
        if (o.state == .in_flight) flight += o.len;
    }
    try testing.expectEqual(retransmits, sender.retransmits);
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
    sim.init(1, .{}, .{});
    defer sim.deinit();
    try sim.connect();
    try testing.expectEqual(Association.State.established, sim.a.association.state);
    try testing.expectEqual(sim.a.association.local_tag, sim.b.association.peer_tag);
    try testing.expectEqual(sim.b.association.local_tag, sim.a.association.peer_tag);
}

test "one side opening alone still connects" {
    var sim: Sim = undefined;
    sim.init(2, .{ .loss = 30 }, .{});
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
    sim.init(3, .{ .loss = 10, .duplicate = 5, .delay_ms = 20, .jitter_ms = 30 }, .{});
    defer sim.deinit();
    try sim.connect();
    try transfer(&sim, 300, .{});
    try expectIntact(sim.b.received.items, true, 300, true);
}

test "reliable unordered delivery over a hostile link" {
    var sim: Sim = undefined;
    sim.init(4, .{ .loss = 10, .duplicate = 5, .delay_ms = 20, .jitter_ms = 30 }, .{});
    defer sim.deinit();
    try sim.connect();
    try transfer(&sim, 300, .{ .unordered = true });
    try expectIntact(sim.b.received.items, false, 300, true);
}

test "unreliable messages never duplicate and release memory" {
    var sim: Sim = undefined;
    sim.init(5, .{ .loss = 15, .duplicate = 5, .delay_ms = 20, .jitter_ms = 30 }, .{});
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
    sim.init(6, .{ .loss = 15, .delay_ms = 20, .jitter_ms = 30 }, .{});
    defer sim.deinit();
    try sim.connect();
    try transfer(&sim, 200, .{ .max_retransmits = 1 });
    try expectIntact(sim.b.received.items, true, 200, false);
    try testing.expectEqual(@as(usize, 0), sim.b.association.receiver.?.held);
}

test "timed partial reliability" {
    var sim: Sim = undefined;
    sim.init(7, .{ .loss = 20, .delay_ms = 50, .jitter_ms = 50 }, .{});
    defer sim.deinit();
    try sim.connect();
    try transfer(&sim, 100, .{ .lifetime_ms = 150 });
    try expectIntact(sim.b.received.items, true, 100, false);
    try testing.expectEqual(@as(usize, 0), sim.a.association.sender.?.held);
}

test "TSN wraparound" {
    var sim: Sim = undefined;
    sim.init(8, .{ .loss = 5, .jitter_ms = 10 }, .{});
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
    sim.init(9, .{ .loss = 10, .jitter_ms = 10 }, .{});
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

    // The stream is reusable from SSN 0 afterwards.
    try sim.a.association.send(1, 53, "after", .{});
    try sim.runUntil(60_000, struct {
        fn f(s: *Sim) bool {
            return s.b.received.items.len == 2;
        }
    }.f);
}

test "graceful shutdown delivers queued data first" {
    var sim: Sim = undefined;
    sim.init(10, .{ .loss = 10, .jitter_ms = 10 }, .{});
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
    sim.init(11, .{}, .{});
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
    sim.init(12, .{}, .{ .timing = .{ .rto_max_ms = 1000 } });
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
    sim.init(13, .{}, .{ .send_buffer = 64 * 1024 });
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
    try testing.expectEqual(@as(usize, 64), accepted);
    try sim.runUntil(60_000, struct {
        fn f(s: *Sim) bool {
            return s.b.received.items.len == 64;
        }
    }.f);
}

test "survives garbage with valid checksums" {
    var sim: Sim = undefined;
    sim.init(14, .{}, .{});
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
        // Plausible chunk headers reach deeper into the parsers.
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
        sim.init(seed, .{ .loss = 20, .duplicate = 10, .delay_ms = 15, .jitter_ms = 40 }, .{});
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
    sim.init(1, .{}, .{});
    defer sim.deinit();
    try sim.connect();
    const b = &sim.b;
    // The peer resets stream 1 once TSN cum+1 arrives, then sends the new
    // incarnation's first message before that last old one.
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
    sim.init(2, .{}, .{});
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
        sim.init(3, .{}, .{});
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
