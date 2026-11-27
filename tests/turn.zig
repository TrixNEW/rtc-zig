//! A peer behind a TURN relay: the direct path is blocked, so ICE has to pick
//! the relayed candidate, and every datagram goes through a minimal TURN
//! server implementing RFC 8656 allocations, permissions, and channels.

const std = @import("std");
const rtc = @import("rtc");
const stun = rtc.stun;
const testing = std.testing;

const ms = std.time.ns_per_ms;

const username = "user";
const password = "secret";
const realm = "rtc-zig.test";
const nonce = "nonce-1";

const Datagram = struct { from: rtc.IpAddress, to: rtc.IpAddress, len: usize, bytes: [rtc.max_datagram]u8 };

const Server = struct {
    address: rtc.IpAddress,
    relayed: rtc.IpAddress,
    client: ?rtc.IpAddress = null,
    permissions: std.ArrayList(rtc.IpAddress) = .empty,
    channels: std.ArrayList(struct { number: u16, peer: rtc.IpAddress }) = .empty,
    out: std.ArrayList(Datagram) = .empty,
    channel_data_seen: usize = 0,
    key: [16]u8,

    fn deinit(s: *Server) void {
        s.permissions.deinit(testing.allocator);
        s.channels.deinit(testing.allocator);
        s.out.deinit(testing.allocator);
    }

    fn emit(s: *Server, from: rtc.IpAddress, to: rtc.IpAddress, data: []const u8) !void {
        var d: Datagram = .{ .from = from, .to = to, .len = data.len, .bytes = undefined };
        @memcpy(d.bytes[0..data.len], data);
        try s.out.append(testing.allocator, d);
    }

    fn permitted(s: *const Server, peer: rtc.IpAddress) bool {
        for (s.permissions.items) |p| {
            if (std.mem.eql(u8, &p.ip4.bytes, &peer.ip4.bytes)) return true;
        }
        return false;
    }

    /// A datagram for the server's own address, from the client.
    fn fromClient(s: *Server, from: rtc.IpAddress, data: []const u8) !void {
        if (data[0] >= 0x40 and data[0] <= 0x4f) {
            const number = std.mem.readInt(u16, data[0..2], .big);
            const len = std.mem.readInt(u16, data[2..4], .big);
            for (s.channels.items) |c| if (c.number == number) {
                s.channel_data_seen += 1;
                return s.emit(s.relayed, c.peer, data[4..][0..len]);
            };
            return;
        }
        const m = try stun.parse(data);
        if (m.method == .send and m.class == .indication) {
            const peer = m.xor_peer_address orelse return;
            if (s.permitted(peer)) try s.emit(s.relayed, peer, m.data orelse return);
            return;
        }
        if (m.class != .request) return;

        var buffer: [512]u8 = undefined;
        if (m.integrity_offset == null or !m.verifyIntegrity(&s.key)) {
            var b = try stun.Builder.init(&buffer, m.method, .failure, &m.transaction_id);
            try b.addErrorCode(401, "Unauthorized");
            try b.add(.realm, realm);
            try b.add(.nonce, nonce);
            try b.addFingerprint();
            return s.emit(s.address, from, b.finish());
        }

        var b = try stun.Builder.init(&buffer, m.method, .success, &m.transaction_id);
        switch (m.method) {
            .allocate => {
                s.client = from;
                try b.addXorAddress(.xor_relayed_address, s.relayed);
                try b.addXorAddress(.xor_mapped_address, from);
                try b.addU32(.lifetime, 600);
            },
            .refresh => try b.addU32(.lifetime, m.lifetime orelse 600),
            .create_permission => try s.permissions.append(testing.allocator, m.xor_peer_address orelse return),
            .channel_bind => try s.channels.append(testing.allocator, .{ .number = m.channel_number orelse return, .peer = m.xor_peer_address orelse return }),
            else => return,
        }
        try b.addIntegrity(&s.key);
        try b.addFingerprint();
        try s.emit(s.address, from, b.finish());
    }

    /// A datagram for the relayed address, from some peer on the internet.
    fn fromPeer(s: *Server, from: rtc.IpAddress, data: []const u8) !void {
        const client = s.client orelse return;
        if (!s.permitted(from)) return;
        for (s.channels.items) |c| if (c.peer.eql(&from)) {
            var framed: [rtc.max_datagram + 4]u8 = undefined;
            std.mem.writeInt(u16, framed[0..2], c.number, .big);
            std.mem.writeInt(u16, framed[2..4], @intCast(data.len), .big);
            @memcpy(framed[4..][0..data.len], data);
            return s.emit(s.address, client, framed[0 .. 4 + data.len]);
        };
        var buffer: [rtc.max_datagram + 64]u8 = undefined;
        var transaction: stun.TransactionId = @splat(3);
        var b = try stun.Builder.init(&buffer, .data, .indication, &transaction);
        try b.addXorAddress(.xor_peer_address, from);
        try b.add(.data, data);
        try s.emit(s.address, client, b.finish());
    }
};

test "connects and carries data through a TURN relay" {
    var prng = std.Random.DefaultPrng.init(21);
    var certificate: rtc.Certificate = undefined;
    try certificate.generate(prng.random());
    defer certificate.deinit();

    var server: Server = .{
        .address = try rtc.IpAddress.parse("203.0.113.1", 3478),
        .relayed = try rtc.IpAddress.parse("203.0.113.1", 50000),
        .key = stun.longTermKey(username, realm, password),
    };
    defer server.deinit();

    const a_address = try rtc.IpAddress.parse("10.0.0.1", 4000);
    const b_address = try rtc.IpAddress.parse("198.51.100.2", 5000);
    const turn: rtc.TurnServer = .{ .address = server.address, .username = username, .password = password };
    const a = try rtc.Peer.create(testing.allocator, .{ .certificate = &certificate, .seed = @splat(1), .ice = .{ .turn_servers = &.{turn} } });
    defer a.destroy();
    const b = try rtc.Peer.create(testing.allocator, .{ .certificate = &certificate, .seed = @splat(2) });
    defer b.destroy();
    try a.addHostCandidate(rtc.socket_ip4, a_address);
    try b.addHostCandidate(rtc.socket_ip4, b_address);
    const channel = try a.createChannel(.{ .label = "relayed" });

    var now: u64 = 0;
    var buffer: [rtc.max_datagram]u8 = undefined;
    var offer_buffer: [4096]u8 = undefined;
    var offer: std.Io.Writer = .fixed(&offer_buffer);
    try a.createOffer(now, &offer);

    // Gather until the relayed candidate appears, then signal without trickle.
    var relayed = false;
    for (0..200) |_| {
        while (a.pollTransmit(now, &buffer)) |t| {
            try testing.expect(t.socket >= 2);
            try server.fromClient(a_address, t.data);
        }
        for (server.out.items) |d| a.handleReceive(now, 2, d.from, d.bytes[0..d.len]);
        server.out.clearRetainingCapacity();
        while (a.pollEvent()) |e| if (e == .candidate and e.candidate.kind == .relay) {
            relayed = true;
        };
        if (relayed) break;
        now += 10 * ms;
        a.handleTimeout(now);
    }
    try testing.expect(relayed);
    offer = .fixed(&offer_buffer);
    try a.writeLocalDescription(&offer);
    try testing.expect(std.mem.indexOf(u8, offer.buffered(), "typ relay") != null);

    try b.setRemoteDescription(now, .offer, offer.buffered());
    var answer_buffer: [4096]u8 = undefined;
    var answer: std.Io.Writer = .fixed(&answer_buffer);
    try b.createAnswer(now, &answer);
    try a.setRemoteDescription(now, .answer, answer.buffered());

    var delivered = false;
    var sent = false;
    for (0..3000) |_| {
        while (a.pollTransmit(now, &buffer)) |t| {
            // Only the relay path exists: A's own address is unreachable from B.
            if (t.socket < 2) continue;
            try server.fromClient(a_address, t.data);
        }
        while (b.pollTransmit(now, &buffer)) |t| {
            if (t.to.eql(&server.relayed)) try server.fromPeer(b_address, t.data);
        }
        for (server.out.items) |d| {
            if (d.to.eql(&b_address)) b.handleReceive(now, rtc.socket_ip4, d.from, d.bytes[0..d.len]);
            if (d.to.eql(&a_address)) a.handleReceive(now, 2, d.from, d.bytes[0..d.len]);
        }
        server.out.clearRetainingCapacity();
        while (a.pollEvent()) |_| {}
        while (b.pollEvent()) |e| if (e == .message) {
            try testing.expectEqualStrings("through the relay", e.message.data);
            delivered = true;
        };
        if (!sent and a.getState() == .connected) {
            try a.send(channel, "through the relay", false);
            sent = true;
        }
        if (delivered) break;
        now += 5 * ms;
        a.handleTimeout(now);
        b.handleTimeout(now);
    }
    try testing.expect(delivered);
    try testing.expect(server.channel_data_seen > 0);
}
