//! Echo server: accepts offers over a TCP signaling port and echoes every
//! data channel message back. Signaling is one JSON line each way, the same
//! shape browsers use: {"type":"offer","sdp":"..."}.
//!
//!     zig build example-server -- 127.0.0.1 9000
//!
//! The signaling thread only parses and queues; every peer call happens on
//! the runtime thread, which `wake` interrupts when an offer arrives.

const std = @import("std");
const rtc = @import("rtc");
const Io = std.Io;

const Request = struct {
    offer: []u8,
    answer: ?[]u8 = null,
};

const Shared = struct {
    mutex: Io.Mutex = .init,
    answered: Io.Condition = .init,
    pending: std.ArrayList(*Request) = .empty,
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const host = if (args.len > 1) args[1] else "127.0.0.1";
    const port = if (args.len > 2) try std.fmt.parseInt(u16, args[2], 10) else 9000;

    var seed: [32]u8 = undefined;
    try io.randomSecure(&seed);
    var csprng: std.Random.DefaultCsprng = .init(seed);
    var certificate: rtc.Certificate = undefined;
    try certificate.generate(csprng.random());
    defer certificate.deinit();

    const address = try rtc.IpAddress.parse(host, port);
    var runtime: rtc.Runtime = undefined;
    try runtime.init(gpa, io, .{ .bind = address, .host_addresses = &.{address} });
    defer runtime.deinit();

    var shared: Shared = .{};
    const signaling = try std.Thread.spawn(.{}, serveSignaling, .{ gpa, io, address, &runtime, &shared });
    signaling.detach();
    std.debug.print("listening on {f} (UDP for WebRTC, TCP for signaling)\n", .{address});

    while (true) {
        try runtime.poll(null);
        answerOffers(gpa, &runtime, &certificate, &shared, io);
        while (runtime.pollEvent()) |e| {
            const peer = runtime.peer(e.peer) orelse continue;
            switch (e.event) {
                .message => |m| peer.send(m.channel, m.data, m.binary) catch {},
                .channel_open => |ch| std.debug.print("peer {d}: channel {s} open\n", .{ e.peer.index, peer.channelInfo(ch).?.label }),
                .closed => |reason| {
                    std.debug.print("peer {d}: closed ({t})\n", .{ e.peer.index, reason });
                    runtime.destroyPeer(e.peer);
                },
                else => {},
            }
        }
    }
}

fn answerOffers(gpa: std.mem.Allocator, runtime: *rtc.Runtime, certificate: *rtc.Certificate, shared: *Shared, io: Io) void {
    shared.mutex.lockUncancelable(io);
    defer shared.mutex.unlock(io);
    for (shared.pending.items) |request| {
        request.answer = answer(gpa, runtime, certificate, request.offer) catch |err| blk: {
            std.debug.print("rejected offer: {t}\n", .{err});
            break :blk &.{};
        };
    }
    shared.pending.clearRetainingCapacity();
    shared.answered.broadcast(io);
}

fn answer(gpa: std.mem.Allocator, runtime: *rtc.Runtime, certificate: *rtc.Certificate, offer: []const u8) ![]u8 {
    const handle = try runtime.createPeer(.{ .certificate = certificate, .seed = undefined }, .{});
    errdefer runtime.destroyPeer(handle);
    const peer = runtime.peer(handle).?;
    try peer.setRemoteDescription(runtime.now(), .offer, offer);
    var buffer: [8192]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    try peer.createAnswer(runtime.now(), &w);
    return gpa.dupe(u8, w.buffered());
}

fn serveSignaling(gpa: std.mem.Allocator, io: Io, address: rtc.IpAddress, runtime: *rtc.Runtime, shared: *Shared) !void {
    var server = try address.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    while (true) {
        const stream = try server.accept(io);
        defer stream.close(io);
        exchange(gpa, io, stream, runtime, shared) catch |err| std.debug.print("signaling failed: {t}\n", .{err});
    }
}

fn exchange(gpa: std.mem.Allocator, io: Io, stream: Io.net.Stream, runtime: *rtc.Runtime, shared: *Shared) !void {
    var read_buffer: [16 * 1024]u8 = undefined;
    var reader = stream.reader(io, &read_buffer);
    const line = (try reader.interface.takeDelimiter('\n')) orelse return error.EndOfStream;
    const parsed = try std.json.parseFromSlice(struct { type: []const u8, sdp: []const u8 }, gpa, line, .{});
    defer parsed.deinit();
    if (!std.mem.eql(u8, parsed.value.type, "offer")) return error.NotAnOffer;

    var request: Request = .{ .offer = try gpa.dupe(u8, parsed.value.sdp) };
    defer gpa.free(request.offer);
    {
        shared.mutex.lockUncancelable(io);
        defer shared.mutex.unlock(io);
        try shared.pending.append(gpa, &request);
        runtime.wake();
        while (request.answer == null) try shared.answered.wait(io, &shared.mutex);
    }
    const sdp = request.answer.?;
    defer if (sdp.len > 0) gpa.free(sdp);
    if (sdp.len == 0) return error.Rejected;

    var write_buffer: [1024]u8 = undefined;
    var writer = stream.writer(io, &write_buffer);
    try std.json.Stringify.value(.{ .type = "answer", .sdp = sdp }, .{}, &writer.interface);
    try writer.interface.writeByte('\n');
    try writer.interface.flush();
}
