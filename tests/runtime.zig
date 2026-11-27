//! Two runtimes talking over real loopback UDP sockets.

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
