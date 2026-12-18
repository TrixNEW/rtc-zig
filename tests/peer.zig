const std = @import("std");
const rtc = @import("rtc");
const testing = std.testing;

const ms = std.time.ns_per_ms;

const Side = struct {
    peer: *rtc.Peer,
    address: rtc.IpAddress,
    connected: bool = false,
    closed: ?rtc.Peer.CloseReason = null,
    /// Messages and channel closes seen before `closed`.
    messages_at_close: usize = 0,
    channels_closed_at_close: usize = 0,
    opened: std.ArrayList(rtc.Peer.Channel) = .empty,
    channels_closed: usize = 0,
    messages: std.ArrayList(struct { channel: rtc.Peer.Channel, binary: bool, data: []u8 }) = .empty,
    candidates: std.ArrayList(rtc.Candidate) = .empty,
    gathered: bool = false,

    fn deinit(s: *Side) void {
        for (s.messages.items) |m| testing.allocator.free(m.data);
        s.messages.deinit(testing.allocator);
        s.opened.deinit(testing.allocator);
        s.candidates.deinit(testing.allocator);
        s.peer.destroy();
    }

    fn drain(s: *Side) !void {
        while (s.peer.pollEvent()) |event| switch (event) {
            .connected => s.connected = true,
            .closed => |reason| {
                try testing.expect(s.closed == null);
                s.closed = reason;
                s.messages_at_close = s.messages.items.len;
                s.channels_closed_at_close = s.channels_closed;
            },
            .channel_open => |ch| try s.opened.append(testing.allocator, ch),
            .channel_closed => s.channels_closed += 1,
            .message => |m| try s.messages.append(testing.allocator, .{
                .channel = m.channel,
                .binary = m.binary,
                .data = try testing.allocator.dupe(u8, m.data),
            }),
            .candidate => |c| try s.candidates.append(testing.allocator, c),
            .gathering_complete => s.gathered = true,
            .ice_state, .buffered_amount_low => {},
        };
    }
};

const Packet = struct { at: u64, to_a: bool, from: rtc.IpAddress, len: usize, bytes: [rtc.max_datagram]u8 };

const Network = struct {
    a: Side,
    b: Side,
    now: u64 = 0,
    loss: u8 = 0,
    delay_ms: u32 = 5,
    prng: std.Random.DefaultPrng = .init(1),
    queue: std.ArrayList(Packet) = .empty,
    cert_a: rtc.Certificate,
    cert_b: rtc.Certificate,
    socket: rtc.Socket = rtc.socket_ip4,

    fn init(n: *Network, seed: u64, config: rtc.Peer.Config) !void {
        return n.initWith(seed, config, .{ "10.0.0.1", "10.0.0.2" });
    }

    fn initWith(n: *Network, seed: u64, config: rtc.Peer.Config, hosts: [2][]const u8) !void {
        n.* = .{ .a = undefined, .b = undefined, .prng = .init(seed), .cert_a = undefined, .cert_b = undefined };
        try n.cert_a.generate(n.prng.random());
        try n.cert_b.generate(n.prng.random());

        var config_a = config;
        config_a.certificate = &n.cert_a;
        n.prng.random().bytes(&config_a.seed);
        var config_b = config;
        config_b.certificate = &n.cert_b;
        n.prng.random().bytes(&config_b.seed);

        n.a = .{ .peer = try rtc.Peer.create(testing.allocator, config_a), .address = try rtc.IpAddress.parse(hosts[0], 40000) };
        n.b = .{ .peer = try rtc.Peer.create(testing.allocator, config_b), .address = try rtc.IpAddress.parse(hosts[1], 50000) };
        if (n.a.address == .ip6) n.socket = rtc.socket_ip6;
        try n.a.peer.addHostCandidate(n.socket, n.a.address);
        try n.b.peer.addHostCandidate(n.socket, n.b.address);
    }

    /// Like `negotiate`, but candidates travel separately, after the descriptions.
    fn negotiateTrickle(n: *Network) !void {
        var offer_buffer: [4096]u8 = undefined;
        var offer: std.Io.Writer = .fixed(&offer_buffer);
        try n.a.peer.createOffer(n.now, &offer);
        var stripped_offer: [4096]u8 = undefined;
        try n.b.peer.setRemoteDescription(n.now, .offer, withoutCandidates(offer.buffered(), &stripped_offer));

        var answer_buffer: [4096]u8 = undefined;
        var answer: std.Io.Writer = .fixed(&answer_buffer);
        try n.b.peer.createAnswer(n.now, &answer);
        var stripped_answer: [4096]u8 = undefined;
        try n.a.peer.setRemoteDescription(n.now, .answer, withoutCandidates(answer.buffered(), &stripped_answer));

        try trickle(n.a.peer, n.b.peer);
        try trickle(n.b.peer, n.a.peer);
    }

    fn trickle(from: *rtc.Peer, to: *rtc.Peer) !void {
        for (from.agent.localCandidates()) |*c| {
            var line: [256]u8 = undefined;
            var w: std.Io.Writer = .fixed(&line);
            try rtc.sdp.formatCandidate(c, &w);
            try to.addRemoteCandidate(w.buffered());
        }
        to.endOfRemoteCandidates();
    }

    fn withoutCandidates(sdp: []const u8, out: []u8) []const u8 {
        var len: usize = 0;
        var lines = std.mem.splitSequence(u8, sdp, "\r\n");
        while (lines.next()) |line| {
            if (line.len == 0 or std.mem.startsWith(u8, line, "a=candidate") or std.mem.startsWith(u8, line, "a=end-of-candidates")) continue;
            @memcpy(out[len..][0..line.len], line);
            @memcpy(out[len + line.len ..][0..2], "\r\n");
            len += line.len + 2;
        }
        return out[0..len];
    }

    fn deinit(n: *Network) void {
        n.a.deinit();
        n.b.deinit();
        n.cert_a.deinit();
        n.cert_b.deinit();
        n.queue.deinit(testing.allocator);
    }

    fn negotiate(n: *Network) !void {
        var offer_buffer: [4096]u8 = undefined;
        var offer: std.Io.Writer = .fixed(&offer_buffer);
        try n.a.peer.createOffer(n.now, &offer);
        try n.b.peer.setRemoteDescription(n.now, .offer, offer.buffered());

        var answer_buffer: [4096]u8 = undefined;
        var answer: std.Io.Writer = .fixed(&answer_buffer);
        try n.b.peer.createAnswer(n.now, &answer);
        try n.a.peer.setRemoteDescription(n.now, .answer, answer.buffered());
    }

    fn collect(n: *Network, side: *Side, to_a: bool) !void {
        var buffer: [rtc.max_datagram]u8 = undefined;
        while (side.peer.pollTransmit(n.now, &buffer)) |t| {
            if (n.prng.random().uintLessThan(u8, 100) < n.loss) continue;
            const target = if (to_a) n.a.address else n.b.address;
            if (!t.to.eql(&target)) continue;
            var p: Packet = .{ .at = n.now + @as(u64, n.delay_ms) * ms, .to_a = to_a, .from = side.address, .len = t.data.len, .bytes = undefined };
            @memcpy(p.bytes[0..t.data.len], t.data);
            try n.queue.append(testing.allocator, p);
        }
    }

    fn step(n: *Network) !bool {
        try n.a.drain();
        try n.b.drain();
        try n.collect(&n.a, false);
        try n.collect(&n.b, true);

        var next: ?u64 = null;
        for (n.queue.items) |p| next = if (next) |x| @min(x, p.at) else p.at;
        if (n.a.peer.timeout()) |at| next = if (next) |x| @min(x, at) else at;
        if (n.b.peer.timeout()) |at| next = if (next) |x| @min(x, at) else at;
        const at = next orelse return false;
        n.now = @max(n.now, at);

        var i: usize = 0;
        while (i < n.queue.items.len) {
            if (n.queue.items[i].at > n.now) {
                i += 1;
                continue;
            }
            const p = n.queue.swapRemove(i);
            const to = if (p.to_a) &n.a else &n.b;
            to.peer.handleReceive(n.now, n.socket, p.from, p.bytes[0..p.len]);
        }
        n.a.peer.handleTimeout(n.now);
        n.b.peer.handleTimeout(n.now);
        return true;
    }

    fn runUntil(n: *Network, limit_ms: u64, comptime done: fn (*Network) bool) !void {
        const deadline = n.now + limit_ms * ms;
        while (n.now < deadline) {
            if (done(n)) return;
            if (!try n.step()) break;
        }
        try n.a.drain();
        try n.b.drain();
        if (!done(n)) return error.TestTimeout;
    }
};

fn bothConnected(n: *Network) bool {
    return n.a.connected and n.b.connected;
}

fn nethernetChannels(peer: *rtc.Peer) ![2]rtc.Peer.Channel {
    return .{
        try peer.createChannel(.{ .label = "ReliableDataChannel" }),
        try peer.createChannel(.{ .label = "UnreliableDataChannel", .ordered = false, .max_retransmits = 0 }),
    };
}

test "ClientHello arriving before the answer does not need a retransmission" {
    var n: Network = undefined;
    try n.init(1, .{ .certificate = undefined, .seed = undefined });
    defer n.deinit();
    _ = try nethernetChannels(n.a.peer);
    var buffer: [4096]u8 = undefined;
    var description: std.Io.Writer = .fixed(&buffer);
    try n.a.peer.createOffer(n.now, &description);
    try n.b.peer.setRemoteDescription(n.now, .offer, description.buffered());
    description = .fixed(&buffer);
    try n.b.peer.createAnswer(n.now, &description);

    while (!n.b.peer.session.started) {
        try testing.expect(try n.step());
        try testing.expect(n.now < 100 * ms);
    }
    try testing.expect(try n.step());
    try testing.expect(!n.a.peer.has_session);
    try n.a.peer.setRemoteDescription(n.now, .answer, description.buffered());
    try n.runUntil(300, bothConnected);
    try testing.expect(n.now < 500 * ms);
}

test "peers connect, open channels in band, and exchange messages" {
    var n: Network = undefined;
    try n.init(1, .{ .certificate = undefined, .seed = undefined });
    defer n.deinit();

    const channels = try nethernetChannels(n.a.peer);
    try n.negotiate();
    try n.runUntil(10_000, bothConnected);

    try n.runUntil(10_000, struct {
        fn f(net: *Network) bool {
            return net.b.opened.items.len == 2 and net.a.opened.items.len == 2;
        }
    }.f);
    const info = n.b.peer.channelInfo(n.b.opened.items[1]).?;
    try testing.expectEqualStrings("UnreliableDataChannel", info.label);
    try testing.expect(!info.ordered);
    try testing.expectEqual(@as(?u16, 0), info.max_retransmits);
    try testing.expectEqual(@as(?u16, 1), n.a.peer.channelInfo(channels[0]).?.stream);

    try n.a.peer.send(channels[0], "hello", false);
    try n.a.peer.send(channels[0], "", true);
    var big: [100_000]u8 = undefined;
    for (&big, 0..) |*b, i| b.* = @truncate(i);
    try n.a.peer.send(channels[0], &big, true);
    try n.b.peer.send(n.b.opened.items[0], "reply", false);

    try n.runUntil(10_000, struct {
        fn f(net: *Network) bool {
            return net.b.messages.items.len == 3 and net.a.messages.items.len == 1;
        }
    }.f);
    try testing.expectEqualStrings("hello", n.b.messages.items[0].data);
    try testing.expect(!n.b.messages.items[0].binary);
    try testing.expectEqual(@as(usize, 0), n.b.messages.items[1].data.len);
    try testing.expect(n.b.messages.items[1].binary);
    try testing.expectEqualSlices(u8, &big, n.b.messages.items[2].data);
    try testing.expectEqualStrings("reply", n.a.messages.items[0].data);

    const huge = try testing.allocator.alloc(u8, 300_000);
    defer testing.allocator.free(huge);
    try testing.expectError(error.MessageTooLarge, n.a.peer.send(channels[0], huge, true));

    n.a.peer.close(n.now);
    try n.runUntil(10_000, struct {
        fn f(net: *Network) bool {
            return net.a.closed != null and net.b.closed != null;
        }
    }.f);
    try testing.expectEqual(rtc.Peer.CloseReason.closed, n.a.closed.?);
    try testing.expectEqual(rtc.Peer.CloseReason.closed, n.b.closed.?);
}

test "connects and delivers reliably through loss" {
    for ([_]bool{ false, true }) |interleaving| try deliversThroughLoss(interleaving);
}

fn deliversThroughLoss(interleaving: bool) !void {
    var n: Network = undefined;
    try n.init(2, .{ .certificate = undefined, .seed = undefined, .sctp = .{ .interleaving = interleaving } });
    defer n.deinit();
    n.loss = 20;

    const channels = try nethernetChannels(n.a.peer);
    try n.negotiate();
    try n.runUntil(30_000, bothConnected);

    var payload: [2000]u8 = undefined;
    for (0..200) |i| {
        std.mem.writeInt(u32, payload[0..4], @intCast(i), .little);
        try n.a.peer.send(channels[0], payload[0 .. 4 + i * 9], true);
        n.a.peer.send(channels[1], payload[0..64], true) catch {};
    }
    try n.runUntil(120_000, struct {
        fn f(net: *Network) bool {
            var reliable: usize = 0;
            for (net.b.messages.items) |m| {
                if (m.data.len != 64) reliable += 1;
            }
            return reliable == 200;
        }
    }.f);

    var expected: u32 = 0;
    for (n.b.messages.items) |m| {
        if (m.data.len == 64) continue;
        try testing.expectEqual(expected, std.mem.readInt(u32, m.data[0..4], .little));
        expected += 1;
    }
    try testing.expectEqual(interleaving, n.a.peer.stats().interleaving);
}

test "closing a channel closes it on both sides" {
    var n: Network = undefined;
    try n.init(3, .{ .certificate = undefined, .seed = undefined });
    defer n.deinit();
    const channels = try nethernetChannels(n.a.peer);
    try n.negotiate();
    try n.runUntil(10_000, struct {
        fn f(net: *Network) bool {
            return net.b.opened.items.len == 2;
        }
    }.f);

    try n.a.peer.send(channels[0], "last", false);
    n.a.peer.closeChannel(channels[0]);
    try n.runUntil(10_000, struct {
        fn f(net: *Network) bool {
            return net.a.channels_closed == 1 and net.b.channels_closed == 1;
        }
    }.f);
    try testing.expectEqualStrings("last", n.b.messages.items[0].data);
    try testing.expectError(error.InvalidState, n.a.peer.send(channels[0], "late", false));
    try testing.expect(n.a.peer.channelInfo(channels[1]) != null);
}

test "rejects a peer whose certificate does not match its description" {
    var n: Network = undefined;
    try n.init(4, .{ .certificate = undefined, .seed = undefined });
    defer n.deinit();

    var offer_buffer: [4096]u8 = undefined;
    var offer: std.Io.Writer = .fixed(&offer_buffer);
    try n.a.peer.createOffer(n.now, &offer);
    const text = offer.buffered();
    const at = std.mem.indexOf(u8, text, "sha-256 ").? + 8;
    text[at] = if (text[at] == '0') '1' else '0';
    try n.b.peer.setRemoteDescription(n.now, .offer, text);

    var answer_buffer: [4096]u8 = undefined;
    var answer: std.Io.Writer = .fixed(&answer_buffer);
    try n.b.peer.createAnswer(n.now, &answer);
    try n.a.peer.setRemoteDescription(n.now, .answer, answer.buffered());

    try n.runUntil(40_000, struct {
        fn f(net: *Network) bool {
            return net.b.closed != null;
        }
    }.f);
    try testing.expect(!n.b.connected);
    try testing.expectEqual(rtc.Peer.CloseReason.dtls_failed, n.b.closed.?);
}

test "pre-negotiated channels skip DCEP" {
    var n: Network = undefined;
    try n.init(5, .{ .certificate = undefined, .seed = undefined });
    defer n.deinit();
    const a = try n.a.peer.createChannel(.{ .id = 7 });
    const b = try n.b.peer.createChannel(.{ .id = 7 });
    try n.negotiate();
    try n.runUntil(10_000, bothConnected);
    try n.a.peer.send(a, "negotiated", false);
    try n.runUntil(10_000, struct {
        fn f(net: *Network) bool {
            return net.b.messages.items.len == 1;
        }
    }.f);
    try testing.expectEqual(b, n.b.messages.items[0].channel);
}

test "abort tears down the remote quickly" {
    var n: Network = undefined;
    try n.init(6, .{ .certificate = undefined, .seed = undefined });
    defer n.deinit();
    _ = try nethernetChannels(n.a.peer);
    try n.negotiate();
    try n.runUntil(10_000, bothConnected);
    const start = n.now;
    n.a.peer.abort();
    try n.runUntil(10_000, struct {
        fn f(net: *Network) bool {
            return net.b.closed != null;
        }
    }.f);
    try testing.expect(n.now - start < 100 * ms);
}

test "connect timeout fails a peer that never hears back" {
    var n: Network = undefined;
    try n.init(7, .{ .certificate = undefined, .seed = undefined, .connect_timeout_ms = 5000 });
    defer n.deinit();
    n.loss = 100;
    try n.negotiate();
    try n.runUntil(10_000, struct {
        fn f(net: *Network) bool {
            return net.a.closed != null;
        }
    }.f);
    try testing.expectEqual(rtc.Peer.CloseReason.timeout, n.a.closed.?);
}

fn deliversBothWays(n: *Network, channel: rtc.Peer.Channel, label: []const u8) !void {
    const before = n.b.messages.items.len;
    try n.a.peer.send(channel, label, false);
    const Done = struct {
        var target: usize = 0;
        fn f(net: *Network) bool {
            return net.b.messages.items.len >= target;
        }
    };
    Done.target = before + 1;
    try n.runUntil(10_000, Done.f);
    try testing.expectEqualStrings(label, n.b.messages.items[before].data);
}

test "trickled candidates connect" {
    var n: Network = undefined;
    try n.init(8, .{ .certificate = undefined, .seed = undefined });
    defer n.deinit();
    const channels = try nethernetChannels(n.a.peer);
    try n.negotiateTrickle();
    try n.runUntil(10_000, bothConnected);
    try deliversBothWays(&n, channels[0], "trickled");
}

test "IPv6 peers connect" {
    var n: Network = undefined;
    try n.initWith(9, .{ .certificate = undefined, .seed = undefined }, .{ "fd00::1", "fd00::2" });
    defer n.deinit();
    const channels = try nethernetChannels(n.a.peer);
    try n.negotiate();
    try n.runUntil(10_000, bothConnected);
    try deliversBothWays(&n, channels[0], "over IPv6");
}

test "ICE restart keeps the connection and consent alive" {
    var n: Network = undefined;
    try n.init(10, .{ .certificate = undefined, .seed = undefined });
    defer n.deinit();
    const channels = try nethernetChannels(n.a.peer);
    try n.negotiate();
    try n.runUntil(10_000, bothConnected);
    const old_ufrag_a = n.a.peer.agent.localUfrag()[0..8].*;
    const old_ufrag_b = n.b.peer.agent.localUfrag()[0..8].*;

    try n.a.peer.restartIce();
    try n.negotiate();
    try testing.expect(!std.mem.eql(u8, &old_ufrag_a, n.a.peer.agent.localUfrag()));
    try testing.expect(!std.mem.eql(u8, &old_ufrag_b, n.b.peer.agent.localUfrag()));
    var line: [256]u8 = undefined;
    const candidate = "candidate:alt 1 udp 100 10.0.0.2 50001 typ host generation 0 ufrag {s} network-cost 10";
    const old_count = n.a.peer.agent.remote.items.len;
    try testing.expectError(error.InvalidSdp, n.a.peer.addRemoteCandidate("candidate:alt 1 udp 100 10.0.0.2 50001 typ host ufrag"));
    try testing.expectError(error.InvalidSdp, n.a.peer.addRemoteCandidate("candidate:alt 1 udp 100 10.0.0.2 50001 typ host ufrag oldgen ufrag newgen"));
    try n.a.peer.addRemoteCandidate(try std.fmt.bufPrint(&line, candidate, .{&old_ufrag_b}));
    try testing.expectEqual(old_count, n.a.peer.agent.remote.items.len);
    try n.a.peer.addRemoteCandidate(try std.fmt.bufPrint(&line, candidate, .{n.b.peer.agent.localUfrag()}));
    try testing.expectEqual(old_count + 1, n.a.peer.agent.remote.items.len);
    try deliversBothWays(&n, channels[0], "after restart");

    const until = n.now + 40 * std.time.ns_per_s;
    while (n.now < until) _ = try n.step();
    try testing.expectEqual(rtc.Peer.State.connected, n.a.peer.getState());
    try testing.expectEqual(rtc.Peer.State.connected, n.b.peer.getState());
    try deliversBothWays(&n, channels[0], "long after restart");
}

test "an ICE restart survives signaling slower than the consent timeout" {
    var n: Network = undefined;
    try n.init(11, .{ .certificate = undefined, .seed = undefined });
    defer n.deinit();
    const channels = try nethernetChannels(n.a.peer);
    try n.negotiate();
    try n.runUntil(10_000, bothConnected);

    try n.a.peer.restartIce();
    const until = n.now + 40 * std.time.ns_per_s;
    while (n.now < until) _ = try n.step();
    try testing.expectEqual(rtc.Peer.State.connected, n.a.peer.getState());
    try testing.expectEqual(rtc.Peer.State.connected, n.b.peer.getState());
    try n.negotiate();
    try deliversBothWays(&n, channels[0], "after a slow restart");
}

test "only the offerer can restart ICE" {
    var n: Network = undefined;
    try n.init(12, .{ .certificate = undefined, .seed = undefined });
    defer n.deinit();
    _ = try nethernetChannels(n.a.peer);
    try n.negotiate();
    try testing.expectError(error.InvalidState, n.b.peer.restartIce());
}

test "an MTU past the datagram limit is clamped" {
    var n: Network = undefined;
    try n.init(13, .{ .certificate = undefined, .seed = undefined, .mtu = 1600 });
    defer n.deinit();
    try testing.expectEqual(@as(u16, rtc.max_datagram - 4), n.a.peer.config.mtu);
    const channels = try nethernetChannels(n.a.peer);
    try n.negotiate();
    try n.runUntil(10_000, bothConnected);
    var big: [20_000]u8 = undefined;
    @memset(&big, 'b');
    try deliversBothWays(&n, channels[0], &big);
}

test "many channels created before negotiation all get streams" {
    var n: Network = undefined;
    try n.init(14, .{ .certificate = undefined, .seed = undefined, .max_channels = 300 });
    defer n.deinit();
    for (0..200) |i| {
        var label: [16]u8 = undefined;
        _ = try n.a.peer.createChannel(.{ .label = try std.fmt.bufPrint(&label, "c{d}", .{i}) });
    }
    try n.negotiate();
    try n.runUntil(10_000, bothConnected);
}

fn bothOpened(n: *Network) bool {
    return n.a.opened.items.len == 2 and n.b.opened.items.len == 2;
}

/// Runs the network for `duration_ms` of simulated time regardless of progress.
fn runFor(n: *Network, duration_ms: u64) !void {
    const until = n.now + duration_ms * ms;
    while (n.now < until) {
        if (!try n.step()) break;
    }
}

fn sendSequenced(peer: *rtc.Peer, ch: rtc.Peer.Channel, next: *u32, limit: u32, size: usize) !void {
    var payload: [8192]u8 = undefined;
    while (next.* < limit) {
        std.mem.writeInt(u32, payload[0..4], next.*, .little);
        @memset(payload[4..size], @truncate(next.*));
        peer.send(ch, payload[0..size], true) catch |err| switch (err) {
            error.WouldBlock => return,
            else => return err,
        };
        next.* += 1;
    }
}

fn expectSequenced(messages: anytype, size: usize, count: u32) !void {
    var expected: u32 = 0;
    for (messages) |m| {
        if (m.data.len != size) continue;
        try testing.expectEqual(expected, std.mem.readInt(u32, m.data[0..4], .little));
        for (m.data[4..]) |byte| try testing.expectEqual(@as(u8, @truncate(expected)), byte);
        expected += 1;
    }
    try testing.expectEqual(count, expected);
}

test "an oversized message fails even when the receive buffer cannot hold it" {
    var n: Network = undefined;
    try n.init(16, .{ .certificate = undefined, .seed = undefined });
    defer n.deinit();
    const channels = try nethernetChannels(n.a.peer);
    try n.negotiate();
    try n.runUntil(10_000, bothOpened);
    n.b.peer.config.max_message_size = 4;
    n.b.peer.pauseReceive();
    try n.a.peer.send(channels[0], "oversize", true);
    try runFor(&n, 100);
    n.b.peer.resumeReceive();
    while (n.b.peer.pollEventWithin(4)) |event| {
        try testing.expect(event != .message);
    }
    try testing.expectEqual(rtc.Peer.State.failed, n.b.peer.getState());
}

test "a paused receiver holds its window shut without failing and resumes in order" {
    var n: Network = undefined;
    try n.init(15, .{ .certificate = undefined, .seed = undefined });
    defer n.deinit();
    const channels = try nethernetChannels(n.a.peer);
    try n.negotiate();
    try n.runUntil(10_000, bothOpened);

    n.b.peer.pauseReceive();
    var next: u32 = 0;
    const total = 2000;
    try sendSequenced(n.a.peer, channels[0], &next, total, 4000);
    try n.a.peer.send(channels[1], "unreliable while paused", true);
    for (0..12) |_| {
        try runFor(&n, 10_000);
        try sendSequenced(n.a.peer, channels[0], &next, total, 4000);
    }
    try testing.expectEqual(@as(usize, 0), n.b.messages.items.len);
    try testing.expect(n.a.closed == null and n.b.closed == null);
    try testing.expectEqual(rtc.Peer.State.connected, n.a.peer.getState());
    try testing.expect(next < total);

    n.b.peer.resumeReceive();
    const Done = struct {
        var want: u32 = 0;
        var sent: *u32 = undefined;
        var sender: *rtc.Peer = undefined;
        var channel: rtc.Peer.Channel = undefined;
        fn f(net: *Network) bool {
            sendSequenced(sender, channel, sent, want, 4000) catch {};
            var count: usize = 0;
            for (net.b.messages.items) |m| count += @intFromBool(m.data.len == 4000);
            return count == want;
        }
    };
    Done.want = total;
    Done.sent = &next;
    Done.sender = n.a.peer;
    Done.channel = channels[0];
    try n.runUntil(120_000, Done.f);
    try expectSequenced(n.b.messages.items, 4000, total);
}

test "a peer that ends while paused delivers what it received before closed" {
    var n: Network = undefined;
    try n.init(16, .{ .certificate = undefined, .seed = undefined });
    defer n.deinit();
    const channels = try nethernetChannels(n.a.peer);
    try n.negotiate();
    try n.runUntil(10_000, bothOpened);

    n.b.peer.pauseReceive();
    var next: u32 = 0;
    try sendSequenced(n.a.peer, channels[0], &next, 50, 1000);
    try runFor(&n, 2_000);
    try testing.expectEqual(@as(usize, 0), n.b.messages.items.len);

    n.a.peer.abort();
    try runFor(&n, 1_000);
    try testing.expectEqual(rtc.Peer.State.failed, n.b.peer.getState());
    try testing.expect(n.b.closed == null);

    n.b.peer.resumeReceive();
    try n.b.drain();
    try testing.expect(n.b.closed != null);
    try testing.expectEqual(@as(usize, 50), n.b.messages_at_close);
    try testing.expectEqual(@as(usize, 2), n.b.channels_closed_at_close);
    try expectSequenced(n.b.messages.items, 1000, 50);
}

test "repeated pause and resume under traffic loses and reorders nothing" {
    var n: Network = undefined;
    try n.init(17, .{ .certificate = undefined, .seed = undefined });
    defer n.deinit();
    n.loss = 5;
    const channels = try nethernetChannels(n.a.peer);
    try n.negotiate();
    try n.runUntil(30_000, bothOpened);

    var next: u32 = 0;
    const total = 3000;
    var round: usize = 0;
    while (round < 400) : (round += 1) {
        try sendSequenced(n.a.peer, channels[0], &next, total, 1500);
        n.a.peer.send(channels[1], "u", true) catch {};
        if (round % 2 == 0) n.b.peer.pauseReceive() else n.b.peer.resumeReceive();
        try runFor(&n, 50);
    }
    n.b.peer.resumeReceive();
    const Done = struct {
        var sent: *u32 = undefined;
        var sender: *rtc.Peer = undefined;
        var channel: rtc.Peer.Channel = undefined;
        fn f(net: *Network) bool {
            sendSequenced(sender, channel, sent, total, 1500) catch {};
            var count: usize = 0;
            for (net.b.messages.items) |m| count += @intFromBool(m.data.len == 1500);
            return count == total;
        }
    };
    Done.sent = &next;
    Done.sender = n.a.peer;
    Done.channel = channels[0];
    try n.runUntil(300_000, Done.f);
    try expectSequenced(n.b.messages.items, 1500, total);
}

test "a channel opens even while the send buffer is full" {
    var n: Network = undefined;
    try n.init(21, .{ .certificate = undefined, .seed = undefined, .sctp = .{ .send_buffer = 32 * 1024 } });
    defer n.deinit();
    const channels = try nethernetChannels(n.a.peer);
    try n.negotiate();
    try n.runUntil(10_000, struct {
        fn f(net: *Network) bool {
            return net.b.opened.items.len == 2 and net.a.opened.items.len == 2;
        }
    }.f);

    const chunk: [1000]u8 = @splat(7);
    for ([_]usize{ 1000, 1 }) |size| while (true) n.a.peer.send(channels[0], chunk[0..size], true) catch |err| {
        try testing.expectEqual(error.WouldBlock, err);
        break;
    };
    _ = try n.a.peer.createChannel(.{ .label = "late" });
    try n.runUntil(10_000, struct {
        fn f(net: *Network) bool {
            return net.b.opened.items.len == 3 and net.a.opened.items.len == 3;
        }
    }.f);
    try testing.expectEqualStrings("late", n.b.peer.channelInfo(n.b.opened.items[2]).?.label);
}

test "an OPEN the remote cannot have its channel for is refused with a stream reset" {
    var n: Network = undefined;
    try n.init(23, .{ .certificate = undefined, .seed = undefined });
    defer n.deinit();
    const channels = try nethernetChannels(n.a.peer);
    try n.negotiate();
    try n.runUntil(10_000, struct {
        fn f(net: *Network) bool {
            return net.b.opened.items.len == 2;
        }
    }.f);

    // A label past what is accepted, on a free stream of the opener's parity.
    var open: [12 + 2000]u8 = @splat('x');
    @memcpy(open[0..12], &[_]u8{ 0x03, 0, 0, 0, 0, 0, 0, 0, 0x07, 0xd0, 0, 0 });
    const stream = n.a.peer.channelInfo(channels[0]).?.stream.? + 20;
    try n.a.peer.association.send(stream, 50, &open, .{ .admitted = true });
    const Reset = struct {
        var seq: u32 = 0;
        fn done(net: *Network) bool {
            return net.b.peer.association.next_request_seq != seq;
        }
    };
    Reset.seq = n.b.peer.association.next_request_seq;
    try n.runUntil(10_000, Reset.done);
    try testing.expectEqual(2, n.b.opened.items.len);
}

test "the controlled side follows the remote to its new address when its NAT rebinds" {
    var n: Network = undefined;
    try n.init(22, .{ .certificate = undefined, .seed = undefined });
    defer n.deinit();
    const channels = try nethernetChannels(n.a.peer);
    try n.negotiate();
    try n.runUntil(10_000, struct {
        fn f(net: *Network) bool {
            return net.b.opened.items.len == 2;
        }
    }.f);

    // The offerer's NAT gives it a new port; what goes to the old one is lost.
    n.a.address = try rtc.IpAddress.parse("10.0.0.1", 40001);
    try n.a.peer.send(channels[0], "after", false);
    try n.runUntil(15_000, struct {
        fn f(net: *Network) bool {
            return net.b.messages.items.len == 1;
        }
    }.f);
    try n.b.peer.send(n.b.opened.items[0], "reply", false);
    try n.runUntil(15_000, struct {
        fn f(net: *Network) bool {
            return net.a.messages.items.len == 1;
        }
    }.f);
    try testing.expect(n.b.peer.stats().selected_remote.?.eql(&n.a.address));
}
