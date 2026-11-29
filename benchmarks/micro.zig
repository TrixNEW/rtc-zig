//! Microbenchmarks of individual protocol operations. Each prints one JSON
//! line with nanoseconds per operation.

const std = @import("std");
const rtc = @import("rtc");
const Io = std.Io;

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    try stunParse(io);
    try sdpParse(io);
    crc32c(io);
    try dtlsRecords(io);
    try sctpTransfer(io);
}

fn now(io: Io) u64 {
    return @intCast(Io.Timestamp.now(io, .awake).nanoseconds);
}

fn report(name: []const u8, ns_per_op: f64, extra_name: []const u8, extra: f64) void {
    std.debug.print("{{\"implementation\":\"rtc-zig\",\"micro\":\"{s}\",\"ns_per_op\":{d:.1},\"{s}\":{d:.1}}}\n", .{ name, ns_per_op, extra_name, extra });
}

fn stunParse(io: Io) !void {
    var buffer: [256]u8 = undefined;
    const id: [12]u8 = @splat(1);
    var b = try rtc.stun.Builder.init(&buffer, .binding, .request, &id);
    try b.add(.username, "abcdefgh:ijklmnop");
    try b.addU32(.priority, 1);
    try b.addU64(.ice_controlling, 2);
    try b.addFlag(.use_candidate);
    try b.addIntegrity("0123456789abcdef012345");
    try b.addFingerprint();
    const message = b.finish();

    const n = 200_000;
    const start = now(io);
    var ok: usize = 0;
    for (0..n) |_| {
        std.mem.doNotOptimizeAway(message.ptr);
        const m = try rtc.stun.parse(message);
        if (m.verifyIntegrity("0123456789abcdef012345")) ok += 1;
    }
    const elapsed = now(io) - start;
    std.debug.assert(ok == n);
    report("stun_parse_verify", @as(f64, @floatFromInt(elapsed)) / n, "bytes", @floatFromInt(message.len));
}

fn sdpParse(io: Io) !void {
    const text =
        "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0\r\n" ++
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\na=mid:0\r\n" ++
        "a=ice-ufrag:abcd\r\na=ice-pwd:0123456789abcdef012345\r\na=ice-options:trickle\r\n" ++
        "a=fingerprint:sha-256 6B:8B:5D:EA:59:04:20:23:29:C8:87:1C:CD:87:32:BE:DD:8C:66:A5:8E:50:55:EA:8C:D3:B6:5C:09:5E:D6:BC\r\n" ++
        "a=setup:actpass\r\na=sctp-port:5000\r\na=max-message-size:262144\r\n" ++
        "a=candidate:1 1 udp 2122260223 192.168.0.196 46243 typ host\r\n" ++
        "a=candidate:2 1 udp 1686052607 203.0.113.9 46243 typ srflx raddr 192.168.0.196 rport 46243\r\n";
    const n = 50_000;
    const start = now(io);
    for (0..n) |_| {
        std.mem.doNotOptimizeAway(text.ptr);
        std.mem.doNotOptimizeAway(try rtc.sdp.parse(text));
    }
    report("sdp_parse", @as(f64, @floatFromInt(now(io) - start)) / n, "bytes", text.len);
}

fn crc32c(io: Io) void {
    var packet: [1200]u8 = undefined;
    @memset(&packet, 0x42);
    const n = 200_000;
    const start = now(io);
    var sum: u32 = 0;
    for (0..n) |_| {
        std.mem.doNotOptimizeAway(&packet);
        sum +%= std.hash.crc.@"CRC-32/ISCSI".hash(&packet);
    }
    std.mem.doNotOptimizeAway(sum);
    const elapsed = now(io) - start;
    report("crc32c_1200", @as(f64, @floatFromInt(elapsed)) / n, "gib_per_s", @as(f64, 1200 * n) / @as(f64, @floatFromInt(elapsed)) / 1.073741824);
}

/// Encrypt and decrypt one 1160-byte record per operation through Mbed TLS.
fn dtlsRecords(io: Io) !void {
    var prng = std.Random.DefaultPrng.init(1);
    var certificate: rtc.Certificate = undefined;
    try certificate.generate(prng.random());
    defer certificate.deinit();

    const gpa = std.heap.smp_allocator;
    var client: rtc.dtls.Session = undefined;
    var server: rtc.dtls.Session = undefined;
    try client.init(gpa, &certificate, .client, prng.random(), 1200);
    defer client.deinit();
    try server.init(gpa, &certificate, .server, prng.random(), 1200);
    defer server.deinit();
    client.expectFingerprints(&.{certificate.fingerprint});
    server.expectFingerprints(&.{certificate.fingerprint});

    const handshake_start = now(io);
    try client.start(0);
    var buffer: [rtc.max_datagram]u8 = undefined;
    var plain: [rtc.max_datagram]u8 = undefined;
    while (client.state != .connected or server.state != .connected) {
        while (client.queue.pop(&buffer)) |d| {
            try server.feed(0, d.data);
            while (try server.read(&plain)) |_| {}
        }
        while (server.queue.pop(&buffer)) |d| {
            try client.feed(0, d.data);
            while (try client.read(&plain)) |_| {}
        }
    }
    const handshake = now(io) - handshake_start;

    var payload: [1160]u8 = undefined;
    @memset(&payload, 7);
    const n = 100_000;
    const start = now(io);
    for (0..n) |_| {
        const len = try client.write(&payload, &buffer);
        try server.feed(0, buffer[0..len]);
        _ = (try server.read(&plain)).?;
    }
    const elapsed = now(io) - start;
    report("dtls_record_1160", @as(f64, @floatFromInt(elapsed)) / n, "handshake_us", @as(f64, @floatFromInt(handshake)) / 1000.0);
}

/// Bulk transfer between two associations in memory: SCTP cost without crypto or I/O.
fn sctpTransfer(io: Io) !void {
    var prng = std.Random.DefaultPrng.init(2);
    var failing: std.testing.FailingAllocator = .init(std.heap.smp_allocator, .{});
    const gpa = failing.allocator();
    var a: rtc.SctpAssociation = undefined;
    var b: rtc.SctpAssociation = undefined;
    a.init(gpa, prng.random(), .{}, 1160);
    defer a.deinit();
    b.init(gpa, prng.random(), .{}, 1160);
    defer b.deinit();
    a.connect(0);
    b.connect(0);

    var buffer: [1200]u8 = undefined;
    var t: u64 = 0;
    const Pump = struct {
        fn run(from: *rtc.SctpAssociation, to: *rtc.SctpAssociation, at: u64, out: []u8) !usize {
            var packets: usize = 0;
            while (from.pollPacket(at, out)) |p| {
                try to.handlePacket(at, p);
                packets += 1;
            }
            return packets;
        }
    };
    while (!a.isEstablished() or !b.isEstablished()) {
        _ = try Pump.run(&a, &b, t, &buffer);
        _ = try Pump.run(&b, &a, t, &buffer);
        t += std.time.ns_per_ms;
    }
    while (a.pollEvent(std.math.maxInt(usize))) |_| {}
    while (b.pollEvent(std.math.maxInt(usize))) |_| {}

    var message: [1024]u8 = undefined;
    @memset(&message, 1);
    const n = 200_000;
    var sent: usize = 0;
    var delivered: usize = 0;
    var packets: usize = 0;
    const allocations_before = failing.allocations;
    const start = now(io);
    while (delivered < n) {
        while (sent < n) : (sent += 1) a.send(1, 53, &message, .{}) catch break;
        packets += try Pump.run(&a, &b, t, &buffer);
        packets += try Pump.run(&b, &a, t, &buffer);
        while (b.pollEvent(std.math.maxInt(usize))) |e| {
            if (e == .message) delivered += 1;
        }
        while (a.pollEvent(std.math.maxInt(usize))) |_| {}
        t += 100 * std.time.ns_per_us;
        a.handleTimeout(t);
        b.handleTimeout(t);
    }
    const elapsed = now(io) - start;
    std.mem.doNotOptimizeAway(packets);
    const allocations: f64 = @floatFromInt(failing.allocations - allocations_before);
    report("sctp_message_1024", @as(f64, @floatFromInt(elapsed)) / n, "allocations_per_message", allocations / n);
}
