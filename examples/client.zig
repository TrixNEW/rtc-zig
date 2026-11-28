//! Echo client for examples/server.zig: opens a reliable and an unreliable
//! channel, sends a few messages on each, prints the echoes, and closes.
//!
//!     zig build example-client -- 127.0.0.1 9000

const std = @import("std");
const rtc = @import("rtc");
const Io = std.Io;

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const host = if (args.len > 1) args[1] else "127.0.0.1";
    const port = if (args.len > 2) try std.fmt.parseInt(u16, args[2], 10) else 9000;
    const server = try rtc.IpAddress.parse(host, port);

    var seed: [32]u8 = undefined;
    try io.randomSecure(&seed);
    var csprng: std.Random.DefaultCsprng = .init(seed);
    var certificate: rtc.Certificate = undefined;
    try certificate.generate(csprng.random());
    defer certificate.deinit();

    var local = server;
    local.setPort(0);
    var runtime: rtc.Runtime = undefined;
    try runtime.init(gpa, io, .{ .bind = local });
    defer runtime.deinit();
    const handle = try runtime.createPeer(.{ .certificate = &certificate, .seed = undefined }, .{});
    const peer = runtime.peer(handle).?;
    const reliable = try peer.createChannel(.{ .label = "reliable" });
    const unreliable = try peer.createChannel(.{ .label = "unreliable", .ordered = false, .max_retransmits = 0 });

    var offer: [8192]u8 = undefined;
    var w: Io.Writer = .fixed(&offer);
    try peer.createOffer(runtime.now(), &w);
    const answer = try signal(gpa, io, server, w.buffered());
    defer gpa.free(answer);
    try peer.setRemoteDescription(runtime.now(), .answer, answer);

    var open: usize = 0;
    var echoes: usize = 0;
    while (true) {
        try runtime.poll(null);
        while (runtime.pollEvent()) |e| switch (e.event) {
            .channel_open => {
                open += 1;
                if (open < 2) continue;
                for (0..3) |i| {
                    var text: [32]u8 = undefined;
                    try peer.send(reliable, try std.fmt.bufPrint(&text, "reliable {d}", .{i}), false);
                    try peer.send(unreliable, try std.fmt.bufPrint(&text, "unreliable {d}", .{i}), false);
                }
            },
            .message => |m| {
                std.debug.print("echo: {s}\n", .{m.data});
                // Unreliable messages may be lost, so stop once the reliable ones are back.
                if (m.channel == reliable) echoes += 1;
                if (echoes == 3) peer.close(runtime.now());
            },
            .closed => |reason| {
                std.debug.print("closed ({t})\n", .{reason});
                return;
            },
            else => {},
        };
    }
}

fn signal(gpa: std.mem.Allocator, io: Io, server: rtc.IpAddress, offer: []const u8) ![]u8 {
    const stream = try server.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var write_buffer: [1024]u8 = undefined;
    var writer = stream.writer(io, &write_buffer);
    try std.json.Stringify.value(.{ .type = "offer", .sdp = offer }, .{}, &writer.interface);
    try writer.interface.writeByte('\n');
    try writer.interface.flush();

    var read_buffer: [16 * 1024]u8 = undefined;
    var reader = stream.reader(io, &read_buffer);
    const line = (try reader.interface.takeDelimiter('\n')) orelse return error.NoAnswer;
    const parsed = try std.json.parseFromSlice(struct { type: []const u8, sdp: []const u8 }, gpa, line, .{});
    defer parsed.deinit();
    return gpa.dupe(u8, parsed.value.sdp);
}
