//! Interop check against an external WebRTC peer that echoes data channel
//! messages (see `interop/pion`). Runs with rtc-zig offering and answering,
//! each with and without offering SCTP message interleaving, over loopback,
//! and exits non-zero on any failure.
//!
//! Usage: driver <peer executable> [peer arguments...]

const std = @import("std");
const rtc = @import("rtc");
const Io = std.Io;

const ms = std.time.ns_per_ms;

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 2) return error.MissingPeerExecutable;

    var seed: [32]u8 = undefined;
    try init.io.randomSecure(&seed);
    var csprng: std.Random.DefaultCsprng = .init(seed);
    var certificate: rtc.Certificate = undefined;
    try certificate.generate(csprng.random());
    defer certificate.deinit();

    var failed = false;
    for ([_]bool{ false, true }) |interleaving| {
        for ([_]Role{ .offer, .answer }) |role| {
            const negotiated = run(init.gpa, init.io, &certificate, args[1..], role, interleaving) catch |err| {
                std.debug.print("FAIL rtc-zig as {t}, interleaving offered {}: {t}\n", .{ role, interleaving, err });
                failed = true;
                continue;
            };
            std.debug.print("PASS rtc-zig as {t}, interleaving offered {}, negotiated {}\n", .{ role, interleaving, negotiated });
        }
    }
    if (failed) std.process.exit(1);
}

const Role = enum { offer, answer };

const Echo = struct {
    sent: usize = 0,
    received: usize = 0,
};

/// Returns whether message interleaving was negotiated.
fn run(gpa: std.mem.Allocator, io: Io, certificate: *rtc.Certificate, peer_argv: []const [:0]const u8, role: Role, interleaving: bool) !bool {
    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(gpa);
    for (peer_argv) |a| try argv.append(gpa, a);
    try argv.append(gpa, if (role == .offer) "-role=answer" else "-role=offer");

    var child = try std.process.spawn(io, .{ .argv = argv.items, .stdin = .pipe, .stdout = .pipe });
    const result = exchange(gpa, io, certificate, peer_argv, role, interleaving, &child);
    child.stdin.?.close(io);
    child.stdin = null;
    const term = child.wait(io) catch |err| {
        child.kill(io);
        return err;
    };
    const negotiated = try result;
    if (!term.success()) {
        std.debug.print("  echo peer {f}\n", .{term});
        return error.PeerExited;
    }
    return negotiated;
}

fn exchange(gpa: std.mem.Allocator, io: Io, certificate: *rtc.Certificate, peer_argv: []const [:0]const u8, role: Role, interleaving: bool, child: *std.process.Child) !bool {
    var read_buffer: [64 * 1024]u8 = undefined;
    var child_out = child.stdout.?.reader(io, &read_buffer);

    var runtime: rtc.Runtime = undefined;
    try runtime.init(gpa, io, .{ .bind = .{ .ip4 = .loopback(0) } });
    defer runtime.deinit();
    const relay = for (peer_argv) |arg| {
        if (std.mem.eql(u8, arg, "-turn")) break true;
    } else false;
    var servers: [1]rtc.TurnServer = undefined;
    if (relay) {
        const line = (try child_out.interface.takeDelimiter('\n')) orelse return error.PeerExited;
        servers[0] = .{
            .address = .{ .ip4 = .loopback(try std.fmt.parseInt(u16, line, 10)) },
            .username = "rtc",
            .password = "loopback",
        };
    }
    const handle = try runtime.createPeer(.{
        .certificate = certificate,
        .seed = undefined,
        .ice = .{ .turn_servers = if (relay) &servers else &.{} },
        .sctp = .{ .interleaving = interleaving },
    }, .{});
    const peer = runtime.peer(handle).?;

    var description: [16 * 1024]u8 = undefined;
    var w: Io.Writer = .fixed(&description);
    if (role == .offer) {
        _ = try peer.createChannel(.{ .label = "ReliableDataChannel" });
        _ = try peer.createChannel(.{ .label = "UnreliableDataChannel", .ordered = false, .max_retransmits = 0 });
        try peer.createOffer(runtime.now(), &w);
        if (relay) try gatherRelay(&runtime, peer, &w, &description);
        try sendDescription(gpa, io, child.stdin.?, "offer", w.buffered());
        const answer = try readDescription(gpa, &child_out.interface);
        defer gpa.free(answer);
        try peer.setRemoteDescription(runtime.now(), .answer, answer);
    } else {
        const offer = try readDescription(gpa, &child_out.interface);
        defer gpa.free(offer);
        try peer.setRemoteDescription(runtime.now(), .offer, offer);
        try peer.createAnswer(runtime.now(), &w);
        if (relay) try gatherRelay(&runtime, peer, &w, &description);
        try sendDescription(gpa, io, child.stdin.?, "answer", w.buffered());
    }

    var reliable: ?rtc.Peer.Channel = null;
    var unreliable: ?rtc.Peer.Channel = null;
    var reliable_echo: Echo = .{};
    var unreliable_echo: Echo = .{};
    var phase: enum { opening, warmup, dropping, abandoning, recovering, traffic } = .opening;
    var binary: [4096]u8 = undefined;
    for (&binary, 0..) |*byte, i| byte.* = @truncate(i);
    var pattern: [200_000]u8 = undefined;
    // Printable, so peers whose APIs pass text as C strings can echo it intact.
    for (&pattern, 0..) |*b, i| b.* = @intCast(' ' + (i *% 31) % 95);
    const sizes = [_]usize{ 0, 1, 7, 100, 1000, 1200, 4096, 16_000, 65_535, 65_536 };
    var closing = false;
    var negotiated = false;

    const deadline = runtime.now() + 20 * std.time.ns_per_s;
    while (runtime.now() < deadline) {
        try runtime.poll(20 * ms);
        while (runtime.pollEvent()) |e| switch (e.event) {
            .channel_open => |ch| {
                const info = peer.channelInfo(ch).?;
                if (std.mem.eql(u8, info.label, "ReliableDataChannel")) {
                    if (!info.ordered or info.max_retransmits != null) return error.WrongChannelParameters;
                    reliable = ch;
                } else if (std.mem.eql(u8, info.label, "UnreliableDataChannel")) {
                    if (info.ordered or info.max_retransmits != 0) return error.WrongChannelParameters;
                    unreliable = ch;
                }
            },
            .message => |m| {
                if (reliable != null and m.channel == reliable.?) {
                    const index = reliable_echo.received;
                    const size = sizes[index % sizes.len];
                    if (m.data.len != size or !std.mem.eql(u8, m.data, pattern[0..size])) return error.CorruptEcho;
                    if (m.binary != (index % 2 == 0)) return error.WrongMessageType;
                    reliable_echo.received += 1;
                } else if (unreliable != null and m.channel == unreliable.?) {
                    if (!m.binary) return error.WrongMessageType;
                    if (phase == .warmup) {
                        if (!std.mem.eql(u8, m.data, "ready")) return error.CorruptEcho;
                        phase = .dropping;
                        continue;
                    }
                    if (phase == .recovering) {
                        if (!std.mem.eql(u8, m.data, &binary)) return error.CorruptEcho;
                        phase = .traffic;
                        continue;
                    }
                    if (m.data.len != 32 or !std.mem.eql(u8, m.data, pattern[0..32])) return error.CorruptEcho;
                    unreliable_echo.received += 1;
                }
            },
            .channel_closed => |ch| if (unreliable != null and ch == unreliable.?) {
                unreliable = null;
                peer.close(runtime.now());
            },
            .closed => |reason| {
                if (!closing) {
                    std.debug.print("  closed early: {t}, ice {t}\n", .{ reason, peer.iceState() });
                    return error.UnexpectedClose;
                }
                if (reason != .closed) return error.UncleanClose;
                if (unreliable_echo.received == 0) return error.NoUnreliableEcho;
                std.debug.print("  reliable {d}/{d} echoed, unreliable {d}/{d}\n", .{
                    reliable_echo.received, reliable_echo.sent, unreliable_echo.received, unreliable_echo.sent,
                });
                return negotiated;
            },
            .ice_state => |state| std.debug.print("  ice {t}\n", .{state}),
            .connected => {
                if (relay and peer.agent.selectedPath().?.relay == null) return error.DirectConnection;
                negotiated = peer.stats().interleaving;
                std.debug.print("  connected\n", .{});
            },
            .candidate, .gathering_complete, .buffered_amount_low => {},
        };

        if (reliable != null and unreliable != null and reliable_echo.sent == 0 and peer.getState() == .connected) {
            if (phase == .opening) {
                // Before DCEP acknowledgement even an unordered channel sends in order.
                try peer.send(unreliable.?, "ready", true);
                phase = .warmup;
                continue;
            }
            if (phase == .dropping and peer.sendCharge().charged == 0) {
                // Lose the first fragment while most of the message is still queued.
                // A subsequent binary message must survive the (I-)FORWARD-TSN.
                try peer.send(unreliable.?, pattern[0..65_536], true);
                var buf: [rtc.max_datagram]u8 = undefined;
                const dropped = peer.pollTransmit(runtime.now(), &buf) orelse return error.NoFragment;
                if (dropped.data.len < 1000 or peer.bufferedAmount(unreliable.?) == 0) return error.NoFragment;
                phase = .abandoning;
                continue;
            }
            if (phase == .abandoning and peer.sendCharge().charged == 0) {
                try peer.send(unreliable.?, &binary, true);
                phase = .recovering;
                continue;
            }
            if (phase != .traffic) continue;
            for (0..sizes.len * 3) |i| {
                const size = sizes[i % sizes.len];
                try peer.send(reliable.?, pattern[0..size], i % 2 == 0);
                reliable_echo.sent += 1;
            }
            for (0..200) |_| {
                peer.send(unreliable.?, pattern[0..32], true) catch break;
                unreliable_echo.sent += 1;
            }
        }
        if (!closing and reliable_echo.sent > 0 and reliable_echo.received == reliable_echo.sent) {
            closing = true;
            peer.closeChannel(unreliable.?);
        }
    }
    std.debug.print("  timeout during {t}, reliable {d}/{d}, unreliable {d}/{d}, send charge {d}\n", .{
        phase, reliable_echo.received, reliable_echo.sent, unreliable_echo.received, unreliable_echo.sent, peer.sendCharge().charged,
    });
    return error.Timeout;
}

fn gatherRelay(runtime: *rtc.Runtime, peer: *rtc.Peer, w: *Io.Writer, buffer: []u8) !void {
    const deadline = runtime.now() + 5 * std.time.ns_per_s;
    while (runtime.now() < deadline) {
        try runtime.poll(20 * ms);
        while (runtime.pollEvent()) |e| {
            if (e.event != .candidate or e.event.candidate.kind != .relay) continue;
            w.* = .fixed(buffer);
            return peer.writeLocalDescription(w);
        }
    }
    return error.NoRelayCandidate;
}

fn sendDescription(gpa: std.mem.Allocator, io: Io, stdin: Io.File, kind: []const u8, sdp: []const u8) !void {
    const line = try std.json.Stringify.valueAlloc(gpa, .{ .type = kind, .sdp = sdp }, .{});
    defer gpa.free(line);
    try stdin.writeStreamingAll(io, line);
    try stdin.writeStreamingAll(io, "\n");
}

fn readDescription(gpa: std.mem.Allocator, reader: *Io.Reader) ![]u8 {
    const line = (try reader.takeDelimiter('\n')) orelse return error.PeerExited;
    const parsed = try std.json.parseFromSlice(struct { type: []const u8, sdp: []const u8 }, gpa, line, .{});
    defer parsed.deinit();
    return gpa.dupe(u8, parsed.value.sdp);
}
