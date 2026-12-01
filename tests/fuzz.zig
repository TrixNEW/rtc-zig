//! Deterministic mutational fuzzing of every parser and state machine that
//! takes network input. Each target starts from valid samples and applies
//! seeded bit flips, truncations, insertions, and splices, so failures
//! reproduce exactly. `-Dfuzz-iterations` scales the work.

const std = @import("std");
const rtc = @import("rtc");
const options = @import("options");
const testing = std.testing;

const iterations = options.fuzz_iterations;

const Mutator = struct {
    prng: std.Random.DefaultPrng,
    buffer: [rtc.max_datagram + 256]u8 = undefined,

    fn init(seed: u64) Mutator {
        return .{ .prng = .init(seed) };
    }

    fn mutate(m: *Mutator, sample: []const u8) []u8 {
        const r = m.prng.random();
        var len: usize = @min(sample.len, m.buffer.len);
        @memcpy(m.buffer[0..len], sample[0..len]);
        const rounds = 1 + r.uintLessThan(u8, 4);
        for (0..rounds) |_| switch (r.uintLessThan(u8, 6)) {
            0 => if (len > 0) {
                m.buffer[r.uintLessThan(usize, len)] ^= @as(u8, 1) << r.int(u3);
            },
            1 => if (len > 0) {
                m.buffer[r.uintLessThan(usize, len)] = r.int(u8);
            },
            2 => len = r.uintLessThan(usize, len + 1),
            3 => if (len < m.buffer.len) {
                const at = r.uintLessThan(usize, len + 1);
                std.mem.copyBackwards(u8, m.buffer[at + 1 .. len + 1], m.buffer[at..len]);
                m.buffer[at] = r.int(u8);
                len += 1;
            },
            4 => if (len >= 4) {
                // Interesting integers land on length and type fields.
                const at = r.uintLessThan(usize, len - 1);
                const values = [_]u16{ 0, 1, 0x7fff, 0x8000, 0xffff, @intCast(len), @intCast(len -| 4) };
                std.mem.writeInt(u16, m.buffer[at..][0..2], values[r.uintLessThan(usize, values.len)], .big);
            },
            else => if (len > 0) {
                const from = r.uintLessThan(usize, len);
                const to = r.uintLessThan(usize, len);
                const n = @min(len - from, len - to, r.uintLessThan(usize, 32));
                std.mem.copyForwards(u8, m.buffer[to..][0..n], m.buffer[from..][0..n]);
            },
        };
        return m.buffer[0..len];
    }
};

test "fuzz STUN parsing, integrity, and TURN framing" {
    var b_buffer: [256]u8 = undefined;
    const id: [12]u8 = @splat(7);
    var b = try rtc.stun.Builder.init(&b_buffer, .binding, .request, &id);
    try b.add(.username, "abcd:efgh");
    try b.addU32(.priority, 12345);
    try b.addU64(.ice_controlling, 99);
    try b.addFlag(.use_candidate);
    try b.addXorAddress(.xor_mapped_address, try rtc.IpAddress.parse("2001:db8::1", 9));
    try b.addErrorCode(438, "Stale Nonce");
    try b.add(.data, "relayed");
    try b.addIntegrity("password");
    try b.addFingerprint();
    const sample = b.finish();

    var m: Mutator = .init(1);
    for (0..iterations) |_| {
        const input = m.mutate(sample);
        const message = rtc.stun.parse(input) catch continue;
        _ = message.verifyIntegrity("password");
        _ = message.verifyIntegrity("");
    }
}

test "fuzz SDP and candidate parsing" {
    const sample =
        "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\n" ++
        "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=mid:a\r\n" ++
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\na=mid:0\r\n" ++
        "a=ice-ufrag:abcd\r\na=ice-pwd:0123456789abcdef012345\r\na=ice-options:trickle\r\n" ++
        "a=fingerprint:sha-256 6B:8B:5D:EA:59:04:20:23:29:C8:87:1C:CD:87:32:BE:DD:8C:66:A5:8E:50:55:EA:8C:D3:B6:5C:09:5E:D6:BC\r\n" ++
        "a=setup:actpass\r\na=sctp-port:5000\r\na=max-message-size:262144\r\n" ++
        "a=candidate:1 1 udp 2122260223 192.168.0.196 46243 typ host generation 0\r\n" ++
        "a=candidate:2 1 udp 1686052607 203.0.113.9 46243 typ srflx raddr 192.168.0.196 rport 46243\r\n" ++
        "a=end-of-candidates\r\n";
    _ = try rtc.sdp.parse(sample);

    var m: Mutator = .init(2);
    for (0..iterations) |_| {
        const input = m.mutate(sample);
        if (rtc.sdp.parse(input)) |remote| {
            for (remote.remoteCandidates()) |*c| {
                var out: [256]u8 = undefined;
                var w: std.Io.Writer = .fixed(&out);
                try rtc.sdp.formatCandidate(c, &w);
                _ = try rtc.sdp.parseCandidate(w.buffered());
            }
        } else |_| {}
        _ = rtc.sdp.parseCandidate(m.mutate("candidate:2 1 udp 1686052607 203.0.113.9 46243 typ srflx raddr 192.168.0.196 rport 46243")) catch {};
    }
}

const Pair = struct {
    certificate: rtc.Certificate,
    a: *rtc.Peer,
    b: *rtc.Peer,
    a_address: rtc.IpAddress,
    b_address: rtc.IpAddress,
    now: u64 = 0,
    channel: rtc.Peer.Channel = undefined,
    captured: std.ArrayList([]u8) = .empty,

    fn init(p: *Pair, seed: u64) !void {
        var prng = std.Random.DefaultPrng.init(seed);
        p.* = .{
            .certificate = undefined,
            .a = undefined,
            .b = undefined,
            .a_address = try rtc.IpAddress.parse("10.0.0.1", 1),
            .b_address = try rtc.IpAddress.parse("10.0.0.2", 2),
        };
        try p.certificate.generate(prng.random());
        var seed_a: [32]u8 = undefined;
        var seed_b: [32]u8 = undefined;
        prng.random().bytes(&seed_a);
        prng.random().bytes(&seed_b);
        p.a = try rtc.Peer.create(testing.allocator, .{ .certificate = &p.certificate, .seed = seed_a });
        p.b = try rtc.Peer.create(testing.allocator, .{ .certificate = &p.certificate, .seed = seed_b });
        try p.a.addHostCandidate(rtc.socket_ip4, p.a_address);
        try p.b.addHostCandidate(rtc.socket_ip4, p.b_address);
        p.channel = try p.a.createChannel(.{ .label = "fuzz" });

        var offer_buffer: [4096]u8 = undefined;
        var offer: std.Io.Writer = .fixed(&offer_buffer);
        try p.a.createOffer(0, &offer);
        try p.b.setRemoteDescription(0, .offer, offer.buffered());
        var answer_buffer: [4096]u8 = undefined;
        var answer: std.Io.Writer = .fixed(&answer_buffer);
        try p.b.createAnswer(0, &answer);
        try p.a.setRemoteDescription(0, .answer, answer.buffered());

        for (0..2000) |_| {
            try p.exchange(true);
            if (p.a.getState() == .connected and p.b.getState() == .connected) break;
        }
        try testing.expectEqual(rtc.Peer.State.connected, p.b.getState());
        try p.a.send(p.channel, "sample message", false);
        for (0..20) |_| try p.exchange(true);
    }

    fn deinit(p: *Pair) void {
        for (p.captured.items) |c| testing.allocator.free(c);
        p.captured.deinit(testing.allocator);
        p.a.destroy();
        p.b.destroy();
        p.certificate.deinit();
    }

    fn exchange(p: *Pair, capture: bool) !void {
        var buffer: [rtc.max_datagram]u8 = undefined;
        while (p.a.pollTransmit(p.now, &buffer)) |t| {
            if (capture and p.captured.items.len < 64) try p.captured.append(testing.allocator, try testing.allocator.dupe(u8, t.data));
            p.b.handleReceive(p.now, rtc.socket_ip4, p.a_address, t.data);
        }
        while (p.b.pollTransmit(p.now, &buffer)) |t| p.a.handleReceive(p.now, rtc.socket_ip4, p.b_address, t.data);
        while (p.a.pollEvent()) |_| {}
        while (p.b.pollEvent()) |_| {}
        const next = @min(p.a.timeout() orelse std.math.maxInt(u64), p.b.timeout() orelse std.math.maxInt(u64));
        if (next != std.math.maxInt(u64)) p.now = @max(p.now + std.time.ns_per_ms, @min(next, p.now + std.time.ns_per_s));
        p.a.handleTimeout(p.now);
        p.b.handleTimeout(p.now);
    }
};

test "fuzz full peer datagrams from an authenticated path" {
    var pair: Pair = undefined;
    try pair.init(3);
    defer pair.deinit();

    var m: Mutator = .init(4);
    const r = m.prng.random();
    for (0..iterations) |i| {
        const sample = pair.captured.items[r.uintLessThan(usize, pair.captured.items.len)];
        const input = m.mutate(sample);
        pair.b.handleReceive(pair.now, rtc.socket_ip4, pair.a_address, input);
        if (pair.b.getState() != .connected) {
            std.debug.print("REPRO i={d} ice={t} dtls={t} sctp={t} input={x}\n", .{ i, pair.b.agent.state, pair.b.session.state, pair.b.association.state, input });
            break;
        }
        while (pair.b.pollEvent()) |_| {}
        var sink: [rtc.max_datagram]u8 = undefined;
        while (pair.b.pollTransmit(pair.now, &sink)) |t| pair.a.handleReceive(pair.now, rtc.socket_ip4, pair.b_address, t.data);
        if (i % 64 == 0) try pair.exchange(false);
    }
    // DTLS discards forged records, so the connection survives everything above.
    try testing.expectEqual(rtc.Peer.State.connected, pair.b.getState());
}

test "fuzz SCTP and DCEP behind DTLS" {
    var pair: Pair = undefined;
    try pair.init(5);
    defer pair.deinit();

    // Plaintext SCTP packets go straight into the association, past DTLS.
    var m: Mutator = .init(6);
    const r = m.prng.random();
    const association = &pair.b.association;
    var packet: [1200]u8 = undefined;
    for (0..iterations) |_| {
        const len = 16 + r.uintLessThan(usize, 200);
        r.bytes(packet[0..len]);
        std.mem.writeInt(u16, packet[0..2], 5000, .big);
        std.mem.writeInt(u16, packet[2..4], 5000, .big);
        std.mem.writeInt(u32, packet[4..8], association.local_tag, .big);
        // The peers negotiated I-DATA, so data travels as I-DATA (64) and
        // abandonment as I-FORWARD-TSN (194).
        const kinds = [_]u8{ 64, 64, 3, 4, 5, 7, 9, 10, 11, 14, 130, 194 };
        packet[12] = kinds[r.uintLessThan(usize, kinds.len)];
        const chunk_len = 4 + r.uintLessThan(u16, @intCast(len - 12 - 3));
        std.mem.writeInt(u16, packet[14..16], chunk_len, .big);
        if (packet[12] == 64 and len >= 32) {
            // An I-DATA chunk for the fuzz channel's stream near the expected
            // TSN and MID, carrying DCEP or user data.
            std.mem.writeInt(u32, packet[16..20], association.receiver.?.cumulative_tsn +% 1 +% r.uintLessThan(u32, 8), .big);
            std.mem.writeInt(u16, packet[20..22], 1, .big);
            std.mem.writeInt(u32, packet[24..28], r.uintLessThan(u32, 4), .big);
            if (packet[13] & 2 != 0) {
                const ppids = [_]u32{ 50, 51, 53, 56, 57, 1234 };
                std.mem.writeInt(u32, packet[28..32], ppids[r.uintLessThan(usize, ppids.len)], .big);
            } else {
                std.mem.writeInt(u32, packet[28..32], r.uintLessThan(u32, 5), .big);
            }
            if (len > 32 and r.boolean()) packet[32] = 0x03;
        }
        std.mem.writeInt(u32, packet[8..12], sctpChecksum(packet[0..len]), .little);
        association.handlePacket(pair.now, packet[0..len]) catch {};
        while (pair.b.pollEvent()) |_| {}
        var sink: [rtc.max_datagram]u8 = undefined;
        while (pair.b.pollTransmit(pair.now, &sink)) |t| pair.a.handleReceive(pair.now, rtc.socket_ip4, pair.b_address, t.data);
        if (association.state == .closed) break;
    }
}

fn sctpChecksum(packet: []const u8) u32 {
    var crc = std.hash.crc.@"CRC-32/ISCSI".init();
    crc.update(packet[0..8]);
    crc.update(&.{ 0, 0, 0, 0 });
    crc.update(packet[12..]);
    return crc.final();
}

test "fuzz unauthenticated sources are ignored" {
    var pair: Pair = undefined;
    try pair.init(7);
    defer pair.deinit();
    const stranger = try rtc.IpAddress.parse("192.0.2.66", 6666);

    var m: Mutator = .init(8);
    const r = m.prng.random();
    for (0..iterations) |_| {
        const sample = pair.captured.items[r.uintLessThan(usize, pair.captured.items.len)];
        const input = m.mutate(sample);
        // An exact replay of an authenticated check is legitimate ICE (a peer-reflexive
        // candidate) and gets an equally small answer; only forgeries must go unanswered.
        if (std.mem.eql(u8, input, sample)) continue;
        pair.b.handleReceive(pair.now, rtc.socket_ip4, stranger, input);
        var sink: [rtc.max_datagram]u8 = undefined;
        while (pair.b.pollTransmit(pair.now, &sink)) |t| {
            try testing.expect(!t.to.eql(&stranger));
            pair.a.handleReceive(pair.now, rtc.socket_ip4, pair.b_address, t.data);
        }
        while (pair.b.pollEvent()) |_| {}
    }
    try testing.expectEqual(rtc.Peer.State.connected, pair.b.getState());
}

test "peer setup survives every allocation failure" {
    // Event queues drop entries rather than fail a call on OOM, so this checks
    // the outcome that matters: no leak or crash whichever allocation fails.
    var fail_index: usize = 0;
    while (true) : (fail_index += 1) {
        var failing: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail_index });
        setup(failing.allocator()) catch |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            continue;
        };
        if (!failing.has_induced_failure) break;
    }
    try testing.expect(fail_index > 10);
}

const setup = struct {
    fn run(allocator: std.mem.Allocator) !void {
        var prng = std.Random.DefaultPrng.init(9);
        var certificate: rtc.Certificate = undefined;
        try certificate.generate(prng.random());
        defer certificate.deinit();
        const a = try rtc.Peer.create(allocator, .{ .certificate = &certificate, .seed = @splat(1) });
        defer a.destroy();
        const b = try rtc.Peer.create(allocator, .{ .certificate = &certificate, .seed = @splat(2) });
        defer b.destroy();
        try a.addHostCandidate(rtc.socket_ip4, try rtc.IpAddress.parse("10.0.0.1", 1));
        try b.addHostCandidate(rtc.socket_ip4, try rtc.IpAddress.parse("10.0.0.2", 2));
        _ = try a.createChannel(.{ .label = "x" });
        var offer_buffer: [4096]u8 = undefined;
        var offer: std.Io.Writer = .fixed(&offer_buffer);
        try a.createOffer(0, &offer);
        try b.setRemoteDescription(0, .offer, offer.buffered());
        var answer_buffer: [4096]u8 = undefined;
        var answer: std.Io.Writer = .fixed(&answer_buffer);
        try b.createAnswer(0, &answer);
        try a.setRemoteDescription(0, .answer, answer.buffered());
    }
}.run;

test "connection survives allocation failures mid-stream" {
    // The connection may fail after an allocation failure, but it must clean up.
    var prng = std.Random.DefaultPrng.init(10);
    for (0..40) |round| {
        var failing: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 200 + round * 37 });
        var certificate: rtc.Certificate = undefined;
        try certificate.generate(prng.random());
        defer certificate.deinit();
        const allocator = failing.allocator();
        const a = rtc.Peer.create(allocator, .{ .certificate = &certificate, .seed = @splat(3) }) catch continue;
        defer a.destroy();
        const b = rtc.Peer.create(allocator, .{ .certificate = &certificate, .seed = @splat(4) }) catch continue;
        defer b.destroy();
        const a_address = try rtc.IpAddress.parse("10.0.0.1", 1);
        const b_address = try rtc.IpAddress.parse("10.0.0.2", 2);
        a.addHostCandidate(rtc.socket_ip4, a_address) catch continue;
        b.addHostCandidate(rtc.socket_ip4, b_address) catch continue;
        const ch = a.createChannel(.{ .label = "x" }) catch continue;
        var offer_buffer: [4096]u8 = undefined;
        var offer: std.Io.Writer = .fixed(&offer_buffer);
        a.createOffer(0, &offer) catch continue;
        b.setRemoteDescription(0, .offer, offer.buffered()) catch continue;
        var answer_buffer: [4096]u8 = undefined;
        var answer: std.Io.Writer = .fixed(&answer_buffer);
        b.createAnswer(0, &answer) catch continue;
        a.setRemoteDescription(0, .answer, answer.buffered()) catch continue;

        var now: u64 = 0;
        var buffer: [rtc.max_datagram]u8 = undefined;
        for (0..3000) |step| {
            while (a.pollTransmit(now, &buffer)) |t| b.handleReceive(now, rtc.socket_ip4, a_address, t.data);
            while (b.pollTransmit(now, &buffer)) |t| a.handleReceive(now, rtc.socket_ip4, b_address, t.data);
            while (a.pollEvent()) |_| {}
            while (b.pollEvent()) |_| {}
            if (step % 10 == 0) a.send(ch, "payload payload payload", true) catch {};
            now += 5 * std.time.ns_per_ms;
            a.handleTimeout(now);
            b.handleTimeout(now);
        }
    }
}

// Coverage-guided targets: `zig build fuzz -Doptimize=ReleaseSafe --fuzz`
// explores them; a plain test run only replays the corpus.

test "coverage: STUN messages" {
    var sample: [256]u8 = undefined;
    const id: [12]u8 = @splat(3);
    var b = try rtc.stun.Builder.init(&sample, .binding, .request, &id);
    try b.add(.username, "abcdefgh:ijkl");
    try b.addU32(.priority, 1);
    try b.addIntegrity("password");
    try b.addFingerprint();
    try testing.fuzz({}, stunOne, .{ .corpus = &.{b.finish()} });
}

fn stunOne(_: void, smith: *testing.Smith) !void {
    var buffer: [rtc.max_datagram]u8 = undefined;
    const m = rtc.stun.parse(buffer[0..smith.slice(&buffer)]) catch return;
    _ = m.verifyIntegrity("password");
}

test "coverage: SDP and candidates" {
    const offer =
        "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
        "c=IN IP4 0.0.0.0\r\na=mid:0\r\na=ice-ufrag:abcd\r\na=ice-pwd:0123456789abcdef012345\r\n" ++
        "a=fingerprint:sha-256 6B:8B:5D:EA:59:04:20:23:29:C8:87:1C:CD:87:32:BE:DD:8C:66:A5:8E:50:55:EA:8C:D3:B6:5C:09:5E:D6:BC\r\n" ++
        "a=setup:actpass\r\na=sctp-port:5000\r\na=max-message-size:262144\r\n" ++
        "a=candidate:1 1 udp 2122260223 192.168.0.196 46243 typ host\r\n";
    try testing.fuzz({}, sdpOne, .{ .corpus = &.{ offer, "candidate:2 1 udp 1686052607 203.0.113.9 46243 typ srflx raddr 192.168.0.196 rport 46243" } });
}

fn sdpOne(_: void, smith: *testing.Smith) !void {
    var buffer: [4096]u8 = undefined;
    const text = buffer[0..smith.slice(&buffer)];
    _ = rtc.sdp.parse(text) catch {};
    _ = rtc.sdp.parseCandidate(text) catch {};
}

test "coverage: SCTP packets into an established association" {
    try testing.fuzz(false, sctpOne, .{ .corpus = &.{ &.{ 0, 3, 0, 17, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 53, 'x' }, &.{ 3, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 1, 0, 0 } } });
}

test "coverage: SCTP packets into an association using I-DATA" {
    try testing.fuzz(true, sctpOne, .{ .corpus = &.{
        &.{ 64, 2, 0, 21, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 53, 'x' },
        &.{ 64, 0, 0, 21, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 'y' },
        &.{ 194, 0, 0, 16, 0, 0, 0, 3, 0, 1, 0, 1, 0, 0, 0, 0 },
    } });
}

/// Each input is a series of chunk areas; every one is sent as a packet from
/// the peer, with valid ports and tag and a zero checksum, which the
/// association accepts over DTLS.
fn sctpOne(interleaving: bool, smith: *testing.Smith) !void {
    var prng = std.Random.DefaultPrng.init(1);
    var a: rtc.SctpAssociation = undefined;
    var b: rtc.SctpAssociation = undefined;
    a.init(testing.allocator, prng.random(), .{ .interleaving = interleaving }, 1160);
    defer a.deinit();
    b.init(testing.allocator, prng.random(), .{ .interleaving = interleaving }, 1160);
    defer b.deinit();
    a.connect(0);
    b.connect(0);
    var now: u64 = 0;
    var buffer: [1200]u8 = undefined;
    while (!a.isEstablished() or !b.isEstablished()) : (now += std.time.ns_per_ms) {
        while (a.pollPacket(now, &buffer)) |p| try b.handlePacket(now, p);
        while (b.pollPacket(now, &buffer)) |p| try a.handlePacket(now, p);
        if (now > std.time.ns_per_s) return error.NotEstablished;
    }
    while (a.pollEvent(std.math.maxInt(usize))) |_| {}
    while (b.pollEvent(std.math.maxInt(usize))) |_| {}

    var packet: [1200]u8 = undefined;
    for (0..32) |_| {
        if (smith.eosWeightedSimple(1, 3)) break;
        std.mem.writeInt(u16, packet[0..2], 5000, .big);
        std.mem.writeInt(u16, packet[2..4], 5000, .big);
        std.mem.writeInt(u32, packet[4..8], b.local_tag, .big);
        @memset(packet[8..12], 0);
        const len = 12 + smith.slice(packet[12..]);
        try b.handlePacket(now, packet[0..len]);
        now += smith.valueRangeAtMost(u64, 0, 2 * std.time.ns_per_s);
        b.handleTimeout(now);
        while (b.pollEvent(std.math.maxInt(usize))) |_| {}
        while (b.pollPacket(now, &buffer)) |p| a.handlePacket(now, p) catch {};
        while (a.pollEvent(std.math.maxInt(usize))) |_| {}
    }
}
