const std = @import("std");
const rtc = @import("rtc");
const testing = std.testing;

const Recorded = struct { a: bool, event: rtc.Peer.Event, data: ?[]u8 };

const Pair = struct {
    io: std.Io.Threaded,
    certificate: rtc.Certificate,
    a: rtc.Runtime,
    b: rtc.Runtime,

    fn init(pair: *Pair) !void {
        pair.io = .init(testing.allocator, .{});
        const io = pair.io.io();
        var seed: [32]u8 = undefined;
        try io.randomSecure(&seed);
        var csprng: std.Random.DefaultCsprng = .init(seed);
        try pair.certificate.generate(csprng.random());
        const loopback: rtc.IpAddress = .{ .ip4 = .loopback(0) };
        try pair.a.init(testing.allocator, io, .{ .bind = loopback });
        try pair.b.init(testing.allocator, io, .{ .bind = loopback });
    }

    fn deinit(pair: *Pair) void {
        pair.a.deinit();
        pair.b.deinit();
        pair.certificate.deinit();
        pair.io.deinit();
    }

    fn pump(pair: *Pair, events: *std.ArrayList(Recorded)) !void {
        try pair.a.poll(2 * std.time.ns_per_ms);
        try pair.b.poll(2 * std.time.ns_per_ms);
        for ([_]*rtc.Runtime{ &pair.a, &pair.b }, [_]bool{ true, false }) |rt, is_a| {
            while (rt.pollEvent()) |e| {
                const data = if (e.event == .message) try testing.allocator.dupe(u8, e.event.message.data) else null;
                try events.append(testing.allocator, .{ .a = is_a, .event = e.event, .data = data });
            }
        }
    }
};

test "reusing a slot coalesces pending work across peer generations" {
    var pair: Pair = undefined;
    try pair.init();
    defer pair.deinit();
    const rt = &pair.a;
    for (0..32) |i| {
        const h = try rt.createPeer(.{ .certificate = &pair.certificate, .seed = undefined }, .{});
        rt.peer(h).?.markDirty();
        if (i % 4 == 3) try rt.poll(0);
        rt.destroyPeer(h);
        try testing.expect(rt.dirty.items.len <= 1);
        try testing.expect(rt.eventful.items.len <= 1);
    }
    try testing.expect(rt.pollEvent() == null);
}

test "replacing a deadline cannot accumulate unbounded stale timers" {
    var pair: Pair = undefined;
    try pair.init();
    defer pair.deinit();
    const h = try pair.a.createPeer(.{ .certificate = &pair.certificate, .seed = undefined }, .{});
    const p = pair.a.peer(h).?;
    const end = pair.a.now() + 60 * std.time.ns_per_s;
    for (0..256) |i| {
        p.connect_deadline = end - i;
        p.markDirty();
        try pair.a.poll(0);
    }
    try testing.expect(pair.a.timers.count() <= 64);
    try testing.expectEqual(end - 255, pair.a.timers.peek().?.at);
}

test "runtimes connect over loopback and exchange messages" {
    var pair: Pair = undefined;
    try pair.init();
    defer pair.deinit();

    const ha = try pair.a.createPeer(.{ .certificate = &pair.certificate, .seed = undefined }, .{ .dedicated_socket = true });
    const hb = try pair.b.createPeer(.{ .certificate = &pair.certificate, .seed = undefined }, .{});
    const a = pair.a.peer(ha).?;
    const b = pair.b.peer(hb).?;
    const reliable = try a.createChannel(.{ .label = "ReliableDataChannel" });
    const unreliable = try a.createChannel(.{ .label = "UnreliableDataChannel", .ordered = false, .max_retransmits = 0 });

    var offer_buffer: [4096]u8 = undefined;
    var offer: std.Io.Writer = .fixed(&offer_buffer);
    try a.createOffer(pair.a.now(), &offer);
    try b.setRemoteDescription(pair.b.now(), .offer, offer.buffered());
    var answer_buffer: [4096]u8 = undefined;
    var answer: std.Io.Writer = .fixed(&answer_buffer);
    try b.createAnswer(pair.b.now(), &answer);
    try a.setRemoteDescription(pair.a.now(), .answer, answer.buffered());

    var events: std.ArrayList(Recorded) = .empty;
    defer {
        for (events.items) |e| if (e.data) |d| testing.allocator.free(d);
        events.deinit(testing.allocator);
    }

    const start = pair.a.now();
    var sent = false;
    var received: usize = 0;
    while (pair.a.now() - start < 10 * std.time.ns_per_s) {
        try pair.pump(&events);
        if (!sent and a.getState() == .connected and b.getState() == .connected) {
            for (0..100) |i| {
                var message: [1000]u8 = undefined;
                @memset(&message, @truncate(i));
                try a.send(reliable, &message, true);
                try a.send(unreliable, message[0..32], true);
            }
            sent = true;
        }
        received = 0;
        for (events.items) |e| {
            if (!e.a and e.event == .message and e.data.?.len == 1000) received += 1;
        }
        if (received == 100) break;
    }
    try testing.expectEqual(@as(usize, 100), received);

    a.close(pair.a.now());
    while (pair.a.now() - start < 15 * std.time.ns_per_s) {
        try pair.pump(&events);
        if (a.getState() == .closed and b.getState() == .closed) break;
    }
    try testing.expectEqual(rtc.Peer.State.closed, b.getState());
    pair.a.destroyPeer(ha);
    pair.b.destroyPeer(hb);
}

test "dedicated sockets honor port bounds and retire context with the peer" {
    var pair: Pair = undefined;
    try pair.init();
    defer pair.deinit();
    const config: rtc.Peer.Config = .{ .certificate = &pair.certificate, .seed = undefined };
    const occupied = pair.b.localAddress().getPort();
    try testing.expectError(error.InvalidPortRange, pair.a.createPeer(config, .{ .dedicated_socket = true, .port_range_begin = occupied }));
    try testing.expectError(error.AddressInUse, pair.a.createPeer(config, .{ .dedicated_socket = true, .port_range_begin = occupied, .port_range_end = occupied }));
    var old: u8 = 1;
    var new: u8 = 2;
    const first = try pair.a.createPeer(config, .{ .dedicated_socket = true, .context = &old });
    const port = pair.a.peerAddress(first).?.getPort();
    try testing.expect(port != pair.a.localAddress().getPort());
    pair.a.destroyPeer(first);
    const next = try pair.a.createPeer(config, .{ .dedicated_socket = true, .context = &new, .port_range_begin = port, .port_range_end = port });
    try testing.expectEqual(null, pair.a.peerAddress(first));
    try testing.expectEqual(port, pair.a.peerAddress(next).?.getPort());
    var buffer: [4096]u8 = undefined;
    var offer: std.Io.Writer = .fixed(&buffer);
    try pair.a.peer(next).?.createOffer(pair.a.now(), &offer);
    try pair.a.poll(0);
    const e = pair.a.pollEvent().?;
    try testing.expectEqual(next, e.peer);
    try testing.expectEqual(@as(?*anyopaque, &new), e.context);
    try testing.expect(e.event == .candidate);
    try testing.expect(pair.a.pollEvent().?.event == .gathering_complete);
    try testing.expectEqual(null, pair.a.pollEvent());
}

const Trio = struct {
    threaded: std.Io.Threaded,
    certificate: rtc.Certificate,
    server: rtc.Runtime,
    v: rtc.Runtime,
    m: rtc.Runtime,
    /// Per client: the client peer, its server-side peer, and its channel.
    links: [2]struct { client: rtc.Runtime.Handle, server: rtc.Runtime.Handle, channel: rtc.Peer.Channel },
    received_on_server: [2]usize = .{ 0, 0 },

    fn init(t: *Trio) !void {
        t.threaded = .init(testing.allocator, .{});
        errdefer t.threaded.deinit();
        var prng = std.Random.DefaultPrng.init(31);
        try t.certificate.generate(prng.random());
        errdefer t.certificate.deinit();
        const loopback: rtc.IpAddress = .{ .ip4 = .loopback(0) };
        for (t.runtimes(), 0..) |rt, i| {
            rt.init(testing.allocator, t.threaded.io(), .{ .bind = loopback }) catch |err| {
                for (t.runtimes()[0..i]) |prev| prev.deinit();
                return err;
            };
        }
        t.received_on_server = .{ 0, 0 };
    }

    fn deinit(t: *Trio) void {
        for (t.runtimes()) |rt| rt.deinit();
        t.certificate.deinit();
        t.threaded.deinit();
    }

    fn runtimes(t: *Trio) [3]*rtc.Runtime {
        return .{ &t.server, &t.v, &t.m };
    }

    fn routeOf(t: *Trio, address: rtc.IpAddress) ?u32 {
        var it = t.server.routes.iterator();
        while (it.next()) |entry| {
            const key = entry.key_ptr;
            if (key.port == address.getPort() and std.mem.eql(u8, key.bytes[0..4], &address.ip4.bytes)) return entry.value_ptr.*;
        }
        return null;
    }

    fn pump(t: *Trio) !void {
        for (t.runtimes()) |rt| {
            try rt.poll(1 * std.time.ns_per_ms);
            while (rt.pollEvent()) |e| {
                if (rt != &t.server or e.event != .message) continue;
                for (t.links, 0..) |link, i| {
                    if (link.server.index == e.peer.index) t.received_on_server[i] += 1;
                }
            }
        }
    }

    /// Connects a client. With `hide_candidates`, the server learns the client's
    /// address only from its checks, as with a client behind NAT.
    fn connect(t: *Trio, client: *rtc.Runtime, which: usize, hide_candidates: bool) !void {
        const hc = try client.createPeer(.{ .certificate = &t.certificate, .seed = undefined }, .{});
        const hs = try t.server.createPeer(.{ .certificate = &t.certificate, .seed = undefined }, .{});
        const pc = client.peer(hc).?;
        const ps = t.server.peer(hs).?;
        const channel = try pc.createChannel(.{ .label = "data" });
        var offer_buffer: [4096]u8 = undefined;
        var offer: std.Io.Writer = .fixed(&offer_buffer);
        try pc.createOffer(client.now(), &offer);
        var stripped: [4096]u8 = undefined;
        var len: usize = 0;
        var lines = std.mem.splitSequence(u8, offer.buffered(), "\r\n");
        while (lines.next()) |line| {
            if (line.len == 0 or (hide_candidates and std.mem.startsWith(u8, line, "a=candidate"))) continue;
            @memcpy(stripped[len..][0..line.len], line);
            @memcpy(stripped[len + line.len ..][0..2], "\r\n");
            len += line.len + 2;
        }
        try ps.setRemoteDescription(t.server.now(), .offer, stripped[0..len]);
        var answer_buffer: [4096]u8 = undefined;
        var answer: std.Io.Writer = .fixed(&answer_buffer);
        try ps.createAnswer(t.server.now(), &answer);
        try pc.setRemoteDescription(client.now(), .answer, answer.buffered());
        t.links[which] = .{ .client = hc, .server = hs, .channel = channel };
    }
};

test "destroy immediately after abort sends the disconnect before releasing the route" {
    var t: Trio = undefined;
    try t.init();
    defer t.deinit();
    try t.connect(&t.v, 0, false);
    const link = t.links[0];
    const client = t.v.peer(link.client).?;
    const server = t.server.peer(link.server).?;
    const start = t.v.now();
    while (server.getState() != .connected or client.getState() != .connected) {
        if (t.v.now() - start > 5 * std.time.ns_per_s) return error.Timeout;
        try t.pump();
    }
    client.abort();
    t.v.destroyPeer(link.client);
    const aborted = t.server.now();
    while (server.getState() != .closed and server.getState() != .failed) {
        if (t.server.now() - aborted > std.time.ns_per_s) return error.Timeout;
        try t.pump();
    }
}

test "a spoofed check cannot steal another client's route" {
    var t: Trio = undefined;
    try t.init();
    defer t.deinit();
    const io = t.threaded.io();

    try t.connect(&t.v, 0, true);
    try t.connect(&t.m, 1, false);

    // M's client knows the ICE credentials of its own server-side peer, so it can
    // build a request that passes integrity, and it forges V's source address
    // before V's own checks arrive.
    const victim = t.server.peer(t.links[1].server).?;
    var buffer: [256]u8 = undefined;
    const id: [12]u8 = @splat(0x42);
    var b = try rtc.stun.Builder.init(&buffer, .binding, .request, &id);
    var username: [64]u8 = undefined;
    try b.add(.username, try std.fmt.bufPrint(&username, "{s}:attacker", .{victim.agent.localUfrag()}));
    try b.addU32(.priority, 1);
    try b.addU64(.ice_controlling, std.math.maxInt(u64));
    try b.addIntegrity(victim.agent.localPwd());
    try b.addFingerprint();
    const spoof = b.finish();
    const v_address = t.v.localAddress();

    const start = t.server.now();
    while (t.server.now() - start < 10 * std.time.ns_per_s) {
        t.v.shared.socket.send(io, &.{.{ .to = t.server.localAddress(), .data = spoof }});
        try t.pump();
        try testing.expect(t.routeOf(v_address) != t.links[1].server.index);
        const v = t.v.peer(t.links[0].client).?;
        const m = t.m.peer(t.links[1].client).?;
        if (v.getState() == .connected and m.getState() == .connected) break;
    }

    const v = t.v.peer(t.links[0].client).?;
    try testing.expectEqual(rtc.Peer.State.connected, v.getState());
    for (0..20) |_| try v.send(t.links[0].channel, "still mine", false);
    const deadline = t.server.now() + 5 * std.time.ns_per_s;
    while (t.server.now() < deadline and t.received_on_server[0] < 20) {
        t.v.shared.socket.send(io, &.{.{ .to = t.server.localAddress(), .data = spoof }});
        try t.pump();
        try testing.expect(t.routeOf(v_address) != t.links[1].server.index);
    }
    try testing.expectEqual(@as(?u32, t.links[0].server.index), t.routeOf(v_address));
    try testing.expectEqual(@as(usize, 20), t.received_on_server[0]);
    try testing.expectEqual(@as(usize, 0), t.received_on_server[1]);
    try testing.expectEqual(rtc.Peer.State.connected, v.getState());
}

test "reusing a shared socket route requires the previous client to have gone silent" {
    for ([_]bool{ true, false }) |vanished| {
        var t: Trio = undefined;
        try t.init();
        defer t.deinit();
        try t.connect(&t.v, 0, true);
        const start = t.server.now();
        const first = t.v.peer(t.links[0].client).?;
        while (first.getState() != .connected or t.server.peer(t.links[0].server).?.getState() != .connected) {
            if (t.server.now() - start > 5 * std.time.ns_per_s) return error.Timeout;
            try t.pump();
        }
        if (vanished) t.v.destroyPeer(t.links[0].client);
        try t.connect(&t.v, 1, true);
        const winner: usize = @intFromBool(vanished);
        const peer = t.v.peer(t.links[winner].client).?;
        const second = t.server.now();
        while (t.server.now() - second < std.time.ns_per_s or peer.getState() != .connected) {
            if (t.server.now() - second > 5 * std.time.ns_per_s) return error.Timeout;
            try t.pump();
        }
        try testing.expectEqual(t.links[winner].server.index, t.routeOf(t.v.localAddress()).?);
        if (vanished) try testing.expectEqual(.closed, t.server.peer(t.links[0].server).?.getState());
        try peer.send(t.links[winner].channel, "winner", true);
        while (t.received_on_server[winner] == 0) {
            if (t.server.now() - second > 6 * std.time.ns_per_s) return error.Timeout;
            try t.pump();
        }
        try testing.expectEqual(0, t.received_on_server[1 - winner]);
    }
}

test "ICE-lite peers are refused on the shared socket" {
    var pair: Pair = undefined;
    try pair.init();
    defer pair.deinit();
    try testing.expectError(error.IceLiteNeedsDedicatedSocket, pair.a.createPeer(.{
        .certificate = &pair.certificate,
        .seed = undefined,
        .ice = .{ .lite = true },
    }, .{}));
    const handle = try pair.a.createPeer(.{
        .certificate = &pair.certificate,
        .seed = undefined,
        .ice = .{ .lite = true },
    }, .{ .dedicated_socket = true });
    pair.a.destroyPeer(handle);
}

test "sharded runtimes share one port and keep each peer on its shard" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var seed: [32]u8 = undefined;
    try io.randomSecure(&seed);
    var csprng: std.Random.DefaultCsprng = .init(seed);
    var certificate: rtc.Certificate = undefined;
    try certificate.generate(csprng.random());
    defer certificate.deinit();

    const loopback: rtc.IpAddress = .{ .ip4 = .loopback(0) };
    var shards: [4]rtc.Runtime = undefined;
    try rtc.Runtime.initShards(&shards, testing.allocator, io, .{ .bind = loopback });
    defer for (&shards) |*shard| shard.deinit();
    for (shards[1..]) |*shard| try testing.expectEqual(shards[0].localAddress().getPort(), shard.localAddress().getPort());
    var clients: rtc.Runtime = undefined;
    try clients.init(testing.allocator, io, .{ .bind = loopback });
    defer clients.deinit();

    const count = 12;
    var offerers: [count]rtc.Runtime.Handle = undefined;
    var answerers: [count]rtc.Runtime.Handle = undefined;
    var channels: [count]rtc.Peer.Channel = undefined;
    for (0..count) |i| {
        const server = &shards[i % shards.len];
        offerers[i] = try clients.createPeer(.{ .certificate = &certificate, .seed = undefined }, .{ .dedicated_socket = true });
        answerers[i] = try server.createPeer(.{ .certificate = &certificate, .seed = undefined }, .{});
        const a = clients.peer(offerers[i]).?;
        const b = server.peer(answerers[i]).?;
        channels[i] = try a.createChannel(.{ .label = "ReliableDataChannel" });
        var offer_buffer: [4096]u8 = undefined;
        var offer: std.Io.Writer = .fixed(&offer_buffer);
        try a.createOffer(clients.now(), &offer);
        try b.setRemoteDescription(server.now(), .offer, offer.buffered());
        var answer_buffer: [4096]u8 = undefined;
        var answer: std.Io.Writer = .fixed(&answer_buffer);
        try b.createAnswer(server.now(), &answer);
        try a.setRemoteDescription(clients.now(), .answer, answer.buffered());
    }

    var echoed: usize = 0;
    var sent: [count]bool = @splat(false);
    const start = clients.now();
    while (echoed < count and clients.now() - start < 20 * std.time.ns_per_s) {
        try clients.poll(std.time.ns_per_ms);
        while (clients.pollEvent()) |e| switch (e.event) {
            .message => |m| {
                try testing.expectEqualStrings("ping", m.data);
                echoed += 1;
            },
            .closed => return error.ConnectionFailed,
            else => {},
        };
        for (&shards) |*shard| {
            try shard.poll(0);
            while (shard.pollEvent()) |e| switch (e.event) {
                .message => |m| try shard.peer(e.peer).?.send(m.channel, m.data, m.binary),
                .closed => return error.ConnectionFailed,
                else => {},
            };
        }
        for (0..count) |i| {
            const a = clients.peer(offerers[i]).?;
            if (sent[i] or a.getState() != .connected) continue;
            a.send(channels[i], "ping", false) catch continue;
            sent[i] = true;
        }
    }
    try testing.expectEqual(@as(usize, count), echoed);
}

test "tasks posted from other threads run in order and wake the runtime" {
    var threaded: std.Io.Threaded = .init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var rt: rtc.Runtime = undefined;
    try rt.init(testing.allocator, io, .{ .bind = .{ .ip4 = .loopback(0) } });
    defer rt.deinit();

    const Counter = struct {
        task: rtc.Runtime.Task = .{ .run = run },
        poster: usize,
        sequence: usize,
        last: *[4]usize,
        done: *usize,
        disorder: *usize,

        fn run(task: *rtc.Runtime.Task, _: *rtc.Runtime) void {
            const c: *@This() = @fieldParentPtr("task", task);
            if (c.sequence != c.last[c.poster]) c.disorder.* += 1;
            c.last[c.poster] = c.sequence + 1;
            c.done.* += 1;
        }
    };
    const per_thread = 500;
    var last: [4]usize = @splat(0);
    var done: usize = 0;
    var disorder: usize = 0;
    const counters = try testing.allocator.alloc(Counter, 4 * per_thread);
    defer testing.allocator.free(counters);
    for (counters, 0..) |*c, i| c.* = .{
        .poster = i / per_thread,
        .sequence = i % per_thread,
        .last = &last,
        .done = &done,
        .disorder = &disorder,
    };

    const Poster = struct {
        fn run(runtime: *rtc.Runtime, batch: []Counter, poster_io: std.Io) void {
            for (batch, 0..) |*c, i| {
                runtime.post(&c.task);
                if (i % 100 == 0) poster_io.sleep(.fromMilliseconds(2), .awake) catch {};
            }
        }
    };
    var threads: [4]std.Thread = undefined;
    for (&threads, 0..) |*t, i| t.* = try std.Thread.spawn(.{}, Poster.run, .{ &rt, counters[i * per_thread ..][0..per_thread], io });
    defer for (threads) |t| t.join();

    const start = rt.now();
    while (done < counters.len) try rt.poll(60 * std.time.ns_per_s);
    try testing.expect(rt.now() - start < 10 * std.time.ns_per_s);
    try testing.expectEqual(@as(usize, 0), disorder);
}
