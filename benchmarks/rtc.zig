//! rtc-zig side of the transport benchmarks. Two runtimes, each on its own
//! thread, talk over loopback with full DTLS and SCTP. Workloads and output
//! match benchmarks/libdatachannel and benchmarks/pion.
//!
//!     bench [flags] rtt <round trips>
//!     bench [flags] throughput <message size> <seconds> [reliable|unreliable]
//!     bench [flags] hol <pings>
//!     bench [flags] connect <connections> [shards]
//!     bench [flags] connect-serial <connections>
//!     bench [flags] soak <seconds> <connections>
//!     bench [flags] connection-rtt <round trips>
//!     bench [flags] connection-throughput <message size> <seconds>
//!
//! With `shards` (Linux), the answering side runs that many runtimes on one
//! port, each on its own thread, and the offering side that many runtimes too.
//!
//! `--chacha20` selects the suite used by unpatched libdatachannel for an
//! equal-crypto comparison. `--crc32c` disables RFC 9653 zero checksums so
//! every packet carries a CRC32c, as with the other implementations.
//! `--no-interleaving` turns off SCTP message interleaving (RFC 8260), which
//! rtc-zig otherwise negotiates with itself.

const std = @import("std");
const rtc = @import("rtc");
const process = @import("process.zig");
const Io = std.Io;

const ms = std.time.ns_per_ms;
const s = std.time.ns_per_s;

var output_io: Io = undefined;
/// Churn runs setup on one thread, so per-thread allocator caches of
/// short-lived threads do not show up as growth.
var threaded_setup = true;
var implementation: []const u8 = "rtc-zig";
var cipher_preference: rtc.dtls.CipherPreference = .aes_gcm;
var zero_checksum = true;
var interleaving = true;

fn peerConfig(certificate: *rtc.Certificate) rtc.Peer.Config {
    return .{
        .certificate = certificate,
        .seed = undefined,
        .connect_timeout_ms = 120_000,
        .dtls_cipher_preference = cipher_preference,
        .sctp = .{ .zero_checksum = zero_checksum, .interleaving = interleaving },
    };
}

/// Counts allocations, to report allocations per delivered message.
const Counting = struct {
    child: std.mem.Allocator,
    count: std.atomic.Value(u64) = .init(0),
    live: std.atomic.Value(i64) = .init(0),

    fn allocator(c: *Counting) std.mem.Allocator {
        return .{ .ptr = c, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        _ = c.count.fetchAdd(1, .monotonic);
        const result = c.child.rawAlloc(len, alignment, ret);
        if (result != null) _ = c.live.fetchAdd(@intCast(len), .monotonic);
        return result;
    }

    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ret: usize) bool {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        const ok = c.child.rawResize(memory, alignment, len, ret);
        if (ok) _ = c.live.fetchAdd(@as(i64, @intCast(len)) - @as(i64, @intCast(memory.len)), .monotonic);
        return ok;
    }

    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ret: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        _ = c.count.fetchAdd(1, .monotonic);
        const result = c.child.rawRemap(memory, alignment, len, ret);
        if (result != null) _ = c.live.fetchAdd(@as(i64, @intCast(len)) - @as(i64, @intCast(memory.len)), .monotonic);
        return result;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret: usize) void {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        _ = c.live.fetchSub(@intCast(memory.len), .monotonic);
        c.child.rawFree(memory, alignment, ret);
    }
};

var counting: Counting = .{ .child = std.heap.smp_allocator };

pub fn main(init: std.process.Init) !void {
    var args = try init.minimal.args.toSlice(init.arena.allocator());
    while (args.len > 1 and std.mem.startsWith(u8, args[1], "--")) : (args = args[1..]) {
        if (std.mem.eql(u8, args[1], "--chacha20")) {
            implementation = if (zero_checksum) "rtc-zig-chacha20" else "rtc-zig-chacha20-crc32c";
            cipher_preference = .chacha20;
        } else if (std.mem.eql(u8, args[1], "--crc32c")) {
            implementation = if (cipher_preference == .chacha20) "rtc-zig-chacha20-crc32c" else "rtc-zig-crc32c";
            zero_checksum = false;
        } else if (std.mem.eql(u8, args[1], "--no-interleaving")) {
            implementation = "rtc-zig-data";
            interleaving = false;
        } else if (std.mem.eql(u8, args[1], "--libc-allocator")) {
            // Tells allocator retention apart from growth in rtc-zig itself.
            counting.child = std.heap.c_allocator;
        } else return error.Usage;
    }
    if (args.len < 3) return error.Usage;
    const gpa = counting.allocator();
    const io = init.io;
    output_io = io;

    var seed: [32]u8 = undefined;
    try io.randomSecure(&seed);
    var csprng: std.Random.DefaultCsprng = .init(seed);
    var certificate: rtc.Certificate = undefined;
    try certificate.generate(csprng.random());
    defer certificate.deinit();

    const workload = args[1];
    if (std.mem.eql(u8, workload, "rtt")) {
        try rtt(gpa, io, &certificate, try std.fmt.parseInt(usize, args[2], 10));
    } else if (std.mem.eql(u8, workload, "throughput")) {
        const reliable = args.len < 5 or std.mem.eql(u8, args[4], "reliable");
        try throughput(gpa, io, &certificate, try std.fmt.parseInt(usize, args[2], 10), try std.fmt.parseInt(u64, args[3], 10), reliable);
    } else if (std.mem.eql(u8, workload, "connect")) {
        const count = try std.fmt.parseInt(usize, args[2], 10);
        const shards = if (args.len > 3) try std.fmt.parseInt(usize, args[3], 10) else 0;
        try connectSharded(gpa, io, &certificate, count, shards);
    } else if (std.mem.eql(u8, workload, "connect-serial")) {
        try connectSerial(gpa, io, &certificate, try std.fmt.parseInt(usize, args[2], 10));
    } else if (std.mem.eql(u8, workload, "hol")) {
        try headOfLine(gpa, io, &certificate, try std.fmt.parseInt(usize, args[2], 10));
    } else if (std.mem.eql(u8, workload, "soak")) {
        if (args.len < 4) return error.Usage;
        try soak(gpa, io, &certificate, try std.fmt.parseInt(u64, args[2], 10), try std.fmt.parseInt(usize, args[3], 10));
    } else if (std.mem.eql(u8, workload, "connection-rtt")) {
        try connectionRtt(gpa, io, &certificate, try std.fmt.parseInt(usize, args[2], 10));
    } else if (std.mem.eql(u8, workload, "connection-throughput")) {
        if (args.len < 4) return error.Usage;
        try connectionThroughput(gpa, io, &certificate, try std.fmt.parseInt(usize, args[2], 10), try std.fmt.parseInt(u64, args[3], 10));
    } else if (std.mem.eql(u8, workload, "churn")) {
        try churn(gpa, io, &certificate, try std.fmt.parseInt(usize, args[2], 10));
    } else return error.Usage;
}

const Side = struct {
    runtime: rtc.Runtime,
    peers: std.ArrayList(rtc.Runtime.Handle) = .empty,
    /// Reliable and unreliable channels for each offerer peer.
    channels: std.ArrayList([2]rtc.Peer.Channel) = .empty,
};

/// Builds `count` connected pairs, offerer peers on `a` and answerers on `b`.
/// Returns per-connection setup latency in nanoseconds.
fn establish(gpa: std.mem.Allocator, a: *Side, b: *Side, certificate: *rtc.Certificate, count: usize) ![]u64 {
    const started = try gpa.alloc(u64, count);
    defer gpa.free(started);
    const latency = try gpa.alloc(u64, count);
    @memset(latency, 0);

    var description: [8192]u8 = undefined;
    for (0..count) |i| {
        const config = peerConfig(certificate);
        const ha = try a.runtime.createPeer(config, .{ .dedicated_socket = true });
        const hb = try b.runtime.createPeer(config, .{});
        try a.peers.append(gpa, ha);
        try b.peers.append(gpa, hb);
        const pa = a.runtime.peer(ha).?;
        const pb = b.runtime.peer(hb).?;
        try a.channels.append(gpa, .{
            try pa.createChannel(.{ .label = "ReliableDataChannel" }),
            try pa.createChannel(.{ .label = "UnreliableDataChannel", .ordered = false, .max_retransmits = 0 }),
        });

        started[i] = a.runtime.now();
        var w: Io.Writer = .fixed(&description);
        try pa.createOffer(a.runtime.now(), &w);
        try pb.setRemoteDescription(b.runtime.now(), .offer, w.buffered());
        w = .fixed(&description);
        try pb.createAnswer(b.runtime.now(), &w);
        try pa.setRemoteDescription(a.runtime.now(), .answer, w.buffered());
    }

    // Done when every answerer has both channels, so data can flow both ways.
    // Each side runs on its own thread, as the other implementations do.
    var watch: Opening = .{ .side = b, .started = started, .latency = latency, .open = try gpa.alloc(u8, count) };
    defer gpa.free(watch.open);
    @memset(watch.open, 0);
    watch.remaining.store(count, .release);
    const thread = if (threaded_setup) try std.Thread.spawn(.{}, Opening.run, .{&watch}) else null;
    const deadline = a.runtime.now() + 300 * s;
    while (watch.remaining.load(.acquire) > 0 and !watch.failed.load(.acquire) and a.runtime.now() < deadline) {
        try a.runtime.poll(if (threaded_setup) 1 * ms else 0);
        while (a.runtime.pollEvent()) |_| {}
        if (!threaded_setup) watch.step(1 * ms);
    }
    watch.stop.store(true, .release);
    if (thread) |t| t.join();
    if (watch.failed.load(.acquire)) return error.ConnectionFailed;
    if (watch.remaining.load(.acquire) > 0) return error.ConnectTimeout;
    return latency;
}

const Opening = struct {
    side: *Side,
    started: []u64,
    latency: []u64,
    open: []u8,
    remaining: std.atomic.Value(usize) = .init(0),
    failed: std.atomic.Value(bool) = .init(false),
    stop: std.atomic.Value(bool) = .init(false),

    fn run(o: *Opening) void {
        while (!o.stop.load(.acquire) and o.remaining.load(.acquire) > 0) o.step(1 * ms);
    }

    fn step(o: *Opening, wait: u64) void {
        const rt = &o.side.runtime;
        {
            rt.poll(wait) catch return o.failed.store(true, .release);
            while (rt.pollEvent()) |e| switch (e.event) {
                .channel_open => {
                    const i = indexOf(o.side.peers.items, e.peer);
                    o.open[i] += 1;
                    if (o.open[i] == 2) {
                        o.latency[i] = rt.now() - o.started[i];
                        _ = o.remaining.fetchSub(1, .acq_rel);
                    }
                },
                .closed => |reason| {
                    std.debug.print("connection {d} failed: {t}\n", .{ indexOf(o.side.peers.items, e.peer), reason });
                    o.failed.store(true, .release);
                },
                else => {},
            };
        }
    }
};

fn indexOf(handles: []const rtc.Runtime.Handle, handle: rtc.Runtime.Handle) usize {
    return std.mem.indexOfScalar(rtc.Runtime.Handle, handles, handle).?;
}

fn initSides(gpa: std.mem.Allocator, io: Io, a: *Side, b: *Side) !void {
    a.* = .{ .runtime = undefined };
    b.* = .{ .runtime = undefined };
    try a.runtime.init(gpa, io, .{ .bind = .{ .ip4 = .loopback(0) } });
    try b.runtime.init(gpa, io, .{ .bind = .{ .ip4 = .loopback(0) } });
}

fn deinitSides(gpa: std.mem.Allocator, a: *Side, b: *Side) void {
    a.peers.deinit(gpa);
    b.peers.deinit(gpa);
    a.channels.deinit(gpa);
    a.runtime.deinit();
    b.runtime.deinit();
}

const Echo = struct {
    side: *Side,
    stop: std.atomic.Value(bool) = .init(false),
    /// Larger messages are consumed without an echo.
    max_echo: usize = std.math.maxInt(usize),

    fn run(e: *Echo) void {
        const rt = &e.side.runtime;
        while (!e.stop.load(.acquire)) {
            rt.poll(5 * ms) catch return;
            while (rt.pollEvent()) |event| switch (event.event) {
                .message => |m| {
                    if (m.data.len > e.max_echo) continue;
                    const p = rt.peer(event.peer) orelse continue;
                    p.send(m.channel, m.data, m.binary) catch {};
                },
                else => {},
            };
        }
    }
};

fn rtt(gpa: std.mem.Allocator, io: Io, certificate: *rtc.Certificate, count: usize) !void {
    var a: Side = undefined;
    var b: Side = undefined;
    try initSides(gpa, io, &a, &b);
    defer deinitSides(gpa, &a, &b);
    gpa.free(try establish(gpa, &a, &b, certificate, 1));

    var echo: Echo = .{ .side = &b };
    const thread = try std.Thread.spawn(.{}, Echo.run, .{&echo});
    defer {
        echo.stop.store(true, .release);
        thread.join();
    }

    const peer = a.runtime.peer(a.peers.items[0]).?;
    const channel = a.channels.items[0][0];
    const samples = try gpa.alloc(u64, count);
    defer gpa.free(samples);
    var message: [64]u8 = @splat(0);
    const cpu_start = process.cpuTime();

    // Warm up congestion control and caches before measuring.
    for (0..count + 200) |i| {
        std.mem.writeInt(u64, message[0..8], i, .little);
        const sent = a.runtime.now();
        try peer.send(channel, &message, true);
        while (true) {
            try a.runtime.poll(10 * ms);
            var got = false;
            while (a.runtime.pollEvent()) |event| {
                if (event.event == .message and std.mem.readInt(u64, event.event.message.data[0..8], .little) == i) got = true;
            }
            if (got) break;
        }
        if (i >= 200) samples[i - 200] = a.runtime.now() - sent;
    }
    const cpu = process.cpuTime() - cpu_start;
    std.mem.sort(u64, samples, {}, std.sort.asc(u64));
    try report("rtt", .{
        .cipher = peer.stats().cipher_suite,
        .count = count,
        .p50_us = percentile(samples, 50),
        .p95_us = percentile(samples, 95),
        .p99_us = percentile(samples, 99),
        .p999_us = percentile(samples, 99.9),
        .cpu_us_per_round_trip = @as(f64, @floatFromInt(cpu)) / 1000.0 / @as(f64, @floatFromInt(count)),
    });
}

/// Round trips of 64-byte pings on the unordered channel while 256 KiB
/// messages stream one way on the reliable one. Without message
/// interleaving (RFC 8260), each ping waits behind the message being sent.
fn headOfLine(gpa: std.mem.Allocator, io: Io, certificate: *rtc.Certificate, count: usize) !void {
    var a: Side = undefined;
    var b: Side = undefined;
    try initSides(gpa, io, &a, &b);
    defer deinitSides(gpa, &a, &b);
    gpa.free(try establish(gpa, &a, &b, certificate, 1));

    var echo: Echo = .{ .side = &b, .max_echo = 64 };
    const thread = try std.Thread.spawn(.{}, Echo.run, .{&echo});
    defer {
        echo.stop.store(true, .release);
        thread.join();
    }

    const peer = a.runtime.peer(a.peers.items[0]).?;
    const bulk_channel = a.channels.items[0][0];
    const ping_channel = a.channels.items[0][1];
    const bulk = try gpa.alloc(u8, 256 * 1024);
    defer gpa.free(bulk);
    @memset(bulk, 0x42);
    const samples = try gpa.alloc(u64, count);
    defer gpa.free(samples);
    var received: usize = 0;
    var lost: usize = 0;
    const bulk_start = peer.stats().bytes_sent;
    var ping: [64]u8 = @splat(0);
    const start = a.runtime.now();
    for (0..count) |i| {
        // Keep the reliable channel busy while leaving room in the send buffer
        // SCTP shares across channels, so pings are never refused.
        while (peer.stats().bytes_unacknowledged + bulk.len < 768 * 1024) {
            peer.send(bulk_channel, bulk, true) catch break;
        }
        std.mem.writeInt(u64, ping[0..8], i, .little);
        const sent = a.runtime.now();
        peer.send(ping_channel, &ping, true) catch {
            lost += 1;
            continue;
        };
        const deadline = sent + 2 * s;
        while (a.runtime.now() < deadline) {
            try a.runtime.poll(1 * ms);
            var got = false;
            while (a.runtime.pollEvent()) |event| switch (event.event) {
                .message => |m| if (std.mem.readInt(u64, m.data[0..8], .little) == i) {
                    got = true;
                },
                else => {},
            };
            if (got) {
                samples[received] = a.runtime.now() - sent;
                received += 1;
                break;
            }
            while (peer.stats().bytes_unacknowledged + bulk.len < 768 * 1024) {
                peer.send(bulk_channel, bulk, true) catch break;
            }
        } else lost += 1;
    }
    const elapsed = a.runtime.now() - start;
    const sorted = samples[0..received];
    std.mem.sort(u64, sorted, {}, std.sort.asc(u64));
    if (sorted.len == 0) return error.NoPings;
    try report("hol", .{
        .pings = count,
        .received = received,
        .lost = lost,
        .interleaving = peer.stats().interleaving,
        .p50_us = percentile(sorted, 50),
        .p95_us = percentile(sorted, 95),
        .p99_us = percentile(sorted, 99),
        .p999_us = percentile(sorted, 99.9),
        .max_us = percentile(sorted, 100),
        .sent_mib_per_second = @as(f64, @floatFromInt(peer.stats().bytes_sent - bulk_start)) / (@as(f64, @floatFromInt(elapsed)) / s) / (1024 * 1024),
    });
}

fn percentile(sorted: []const u64, p: f64) f64 {
    const index: usize = @intFromFloat(@floor(@as(f64, @floatFromInt(sorted.len - 1)) * p / 100.0));
    return @as(f64, @floatFromInt(sorted[index])) / 1000.0;
}

const Counter = struct {
    side: *Side,
    size: usize,
    stop: std.atomic.Value(bool) = .init(false),
    received: std.atomic.Value(u64) = .init(0),
    first_at: u64 = 0,
    last_at: u64 = 0,
    out_of_order: u64 = 0,
    corrupt: u64 = 0,

    fn run(c: *Counter) void {
        const rt = &c.side.runtime;
        var expected: u64 = 0;
        while (!c.stop.load(.acquire)) {
            rt.poll(5 * ms) catch return;
            while (rt.pollEvent()) |event| switch (event.event) {
                .message => |m| {
                    if (m.data.len != c.size) {
                        c.corrupt += 1;
                        continue;
                    }
                    const seq = std.mem.readInt(u64, m.data[0..8], .little);
                    if (seq < expected) c.out_of_order += 1;
                    expected = seq + 1;
                    const now = rt.now();
                    if (c.first_at == 0) c.first_at = now;
                    c.last_at = now;
                    _ = c.received.fetchAdd(1, .monotonic);
                },
                else => {},
            };
        }
    }
};

fn throughput(gpa: std.mem.Allocator, io: Io, certificate: *rtc.Certificate, size: usize, seconds: u64, reliable: bool) !void {
    var a: Side = undefined;
    var b: Side = undefined;
    try initSides(gpa, io, &a, &b);
    defer deinitSides(gpa, &a, &b);
    gpa.free(try establish(gpa, &a, &b, certificate, 1));

    var counter: Counter = .{ .side = &b, .size = size };
    const thread = try std.Thread.spawn(.{}, Counter.run, .{&counter});

    const peer = a.runtime.peer(a.peers.items[0]).?;
    const channel = a.channels.items[0][if (reliable) 0 else 1];
    const message = try gpa.alloc(u8, size);
    defer gpa.free(message);
    @memset(message, 0x5a);

    const cpu_start = process.cpuTime();
    const allocations_start = counting.count.load(.monotonic);
    const start = a.runtime.now();
    var sent: u64 = 0;
    while (a.runtime.now() - start < seconds * s) {
        while (true) {
            std.mem.writeInt(u64, message[0..8], sent, .little);
            peer.send(channel, message, true) catch |err| switch (err) {
                error.WouldBlock => break,
                else => return err,
            };
            sent += 1;
            // Unreliable traffic has no backpressure from the receiver, so pace it by the window.
            if (!reliable and peer.bufferedAmount(channel) > 256 * 1024) break;
        }
        try a.runtime.poll(1 * ms);
        while (a.runtime.pollEvent()) |_| {}
    }
    // Give in-flight data a moment to land, then stop counting.
    const drain_until = a.runtime.now() + 500 * ms;
    while (a.runtime.now() < drain_until) {
        try a.runtime.poll(10 * ms);
        while (a.runtime.pollEvent()) |_| {}
    }
    counter.stop.store(true, .release);
    thread.join();
    const cpu = process.cpuTime() - cpu_start;

    const allocations = counting.count.load(.monotonic) - allocations_start;
    const received = counter.received.load(.monotonic);
    const elapsed = @as(f64, @floatFromInt(@max(counter.last_at - counter.first_at, 1))) / s;
    try report("throughput", .{
        .cipher = peer.stats().cipher_suite,
        .size = size,
        .reliable = reliable,
        .sent = sent,
        .received = received,
        .messages_per_second = @as(f64, @floatFromInt(received)) / elapsed,
        .mib_per_second = @as(f64, @floatFromInt(received * size)) / elapsed / (1024 * 1024),
        .delivery_rate = @as(f64, @floatFromInt(received)) / @as(f64, @floatFromInt(@max(sent, 1))),
        .out_of_order = counter.out_of_order,
        .corrupt = counter.corrupt,
        .cpu_us_per_message = @as(f64, @floatFromInt(cpu)) / 1000.0 / @as(f64, @floatFromInt(@max(received, 1))),
        .allocations_per_message = @as(f64, @floatFromInt(allocations)) / @as(f64, @floatFromInt(@max(received, 1))),
    });
}

const Worker = struct {
    runtime: *rtc.Runtime,
    /// Answering peers on this runtime and their connection numbers; empty
    /// for offering runtimes, which only need driving.
    handles: std.ArrayList(rtc.Runtime.Handle) = .empty,
    connections: std.ArrayList(usize) = .empty,
    open: std.ArrayList(u8) = .empty,
    started: []u64,
    latency: []u64,
    remaining: *std.atomic.Value(usize),
    failed: *std.atomic.Value(bool),
    stop: *std.atomic.Value(bool),

    fn deinit(w: *Worker, gpa: std.mem.Allocator) void {
        w.handles.deinit(gpa);
        w.connections.deinit(gpa);
        w.open.deinit(gpa);
    }

    fn run(w: *Worker) void {
        const rt = w.runtime;
        while (!w.stop.load(.acquire)) {
            rt.poll(1 * ms) catch return w.failed.store(true, .release);
            while (rt.pollEvent()) |e| switch (e.event) {
                .channel_open => {
                    const i = std.mem.indexOfScalar(rtc.Runtime.Handle, w.handles.items, e.peer) orelse continue;
                    w.open.items[i] += 1;
                    if (w.open.items[i] == 2) {
                        const connection = w.connections.items[i];
                        w.latency[connection] = rt.now() - w.started[connection];
                        _ = w.remaining.fetchSub(1, .acq_rel);
                    }
                },
                .closed => w.failed.store(true, .release),
                else => {},
            };
        }
    }
};

/// One pair's setup, run as tasks on the runtimes' own threads: the offer
/// on the client, the answer on the server, the answer applied on the client.
const Setup = struct {
    task: rtc.Runtime.Task = .{ .run = run },
    step: enum { offer, answer, finish } = .offer,
    done: Io.Event = .unset,
    failed: bool = false,
    connection: usize,
    config: rtc.Peer.Config,
    worker: *Worker,
    offerer: rtc.Runtime.Handle = undefined,
    offer: [4096]u8 = undefined,
    offer_len: usize = 0,
    answer: [4096]u8 = undefined,
    answer_len: usize = 0,

    fn run(task: *rtc.Runtime.Task, rt: *rtc.Runtime) void {
        const setup: *Setup = @fieldParentPtr("task", task);
        setup.step_(rt) catch {
            setup.failed = true;
        };
        setup.done.set(rt.io);
    }

    fn step_(setup: *Setup, rt: *rtc.Runtime) !void {
        switch (setup.step) {
            .offer => {
                // Each connection's clock starts when its offerer is created.
                setup.worker.started[setup.connection] = rt.now();
                setup.offerer = try rt.createPeer(setup.config, .{ .dedicated_socket = true });
                const p = rt.peer(setup.offerer).?;
                _ = try p.createChannel(.{ .label = "ReliableDataChannel" });
                _ = try p.createChannel(.{ .label = "UnreliableDataChannel", .ordered = false, .max_retransmits = 0 });
                var w: Io.Writer = .fixed(&setup.offer);
                try p.createOffer(rt.now(), &w);
                setup.offer_len = w.buffered().len;
            },
            .answer => {
                const handle = try rt.createPeer(setup.config, .{});
                const p = rt.peer(handle).?;
                try p.setRemoteDescription(rt.now(), .offer, setup.offer[0..setup.offer_len]);
                var w: Io.Writer = .fixed(&setup.answer);
                try p.createAnswer(rt.now(), &w);
                setup.answer_len = w.buffered().len;
                const gpa = counting.allocator();
                try setup.worker.handles.append(gpa, handle);
                try setup.worker.connections.append(gpa, setup.connection);
                try setup.worker.open.append(gpa, 0);
            },
            .finish => try rt.peer(setup.offerer).?.setRemoteDescription(rt.now(), .answer, setup.answer[0..setup.answer_len]),
        }
    }
};

/// Sets up every `stride`th pair from `first` on one client and server
/// runtime, which are already polling: all offers, then all answers, then
/// all answers applied, so many handshakes are in flight at once.
fn setUp(io: Io, client: *rtc.Runtime, server: *rtc.Runtime, worker: *Worker, certificate: *rtc.Certificate, first: usize, count: usize, stride: usize, failed: *std.atomic.Value(bool)) void {
    const gpa = counting.allocator();
    var setups: std.ArrayList(Setup) = .empty;
    defer setups.deinit(gpa);
    var i = first;
    while (i < count) : (i += stride) {
        setups.append(gpa, .{ .connection = i, .config = peerConfig(certificate), .worker = worker }) catch return failed.store(true, .release);
    }
    for ([_]@FieldType(Setup, "step"){ .offer, .answer, .finish }) |step| {
        const rt = if (step == .answer) server else client;
        for (setups.items) |*setup| {
            setup.step = step;
            setup.done.reset();
            rt.post(&setup.task);
        }
        for (setups.items) |*setup| {
            setup.done.waitUncancelable(io);
            if (setup.failed) return failed.store(true, .release);
        }
    }
}

/// `count` connections started together. With `shard_count` of 0, one
/// answering and one offering runtime; otherwise `shard_count` answering
/// runtimes sharing one port and as many offering ones. Every runtime polls on
/// its own thread from the start, and pairs are set up on those threads.
fn connectSharded(gpa: std.mem.Allocator, io: Io, certificate: *rtc.Certificate, count: usize, shard_count: usize) !void {
    const loopback: rtc.IpAddress = .{ .ip4 = .loopback(0) };
    const shards = @max(shard_count, 1);
    const servers = try gpa.alloc(rtc.Runtime, shards);
    defer gpa.free(servers);
    if (shard_count == 0) {
        try servers[0].init(gpa, io, .{ .bind = loopback });
    } else {
        try rtc.Runtime.initShards(servers, gpa, io, .{ .bind = loopback });
    }
    defer for (servers) |*r| r.deinit();
    const clients = try gpa.alloc(rtc.Runtime, shards);
    defer gpa.free(clients);
    var initialized: usize = 0;
    defer for (clients[0..initialized]) |*r| r.deinit();
    for (clients) |*r| {
        try r.init(gpa, io, .{ .bind = loopback });
        initialized += 1;
    }

    const started = try gpa.alloc(u64, count);
    defer gpa.free(started);
    const latency = try gpa.alloc(u64, count);
    defer gpa.free(latency);
    @memset(latency, 0);
    var remaining: std.atomic.Value(usize) = .init(count);
    var failed: std.atomic.Value(bool) = .init(false);
    var stop: std.atomic.Value(bool) = .init(false);

    const workers = try gpa.alloc(Worker, 2 * shards);
    defer gpa.free(workers);
    for (workers, 0..) |*w, i| w.* = .{
        .runtime = if (i < shards) &servers[i] else &clients[i - shards],
        .started = started,
        .latency = latency,
        .remaining = &remaining,
        .failed = &failed,
        .stop = &stop,
    };
    defer for (workers) |*w| w.deinit(gpa);

    const threads = try gpa.alloc(std.Thread, workers.len + shards);
    defer gpa.free(threads);
    var spawned: usize = 0;
    defer {
        stop.store(true, .release);
        for (threads[0..spawned]) |t| t.join();
    }
    for (workers) |*w| {
        threads[spawned] = try std.Thread.spawn(.{}, Worker.run, .{w});
        spawned += 1;
    }

    const rss_before = process.residentBytes();
    const cpu_start = process.cpuTime();
    const start = servers[0].now();
    for (0..shards) |k| {
        threads[spawned] = try std.Thread.spawn(.{}, setUp, .{ io, &clients[k], &servers[k], &workers[k], certificate, k, count, shards, &failed });
        spawned += 1;
    }
    const deadline = start + 300 * s;
    while (remaining.load(.acquire) > 0 and !failed.load(.acquire) and servers[0].now() < deadline) {
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    const total = servers[0].now() - start;
    const cpu = process.cpuTime() - cpu_start;
    if (failed.load(.acquire)) return error.ConnectionFailed;
    if (remaining.load(.acquire) > 0) return error.ConnectTimeout;
    try io.sleep(.fromSeconds(1), .awake);
    const rss_after = process.residentBytes();

    std.mem.sort(u64, latency, {}, std.sort.asc(u64));
    try report("connect", .{
        .connections = count,
        .shards = shard_count,
        .total_ms = @as(f64, @floatFromInt(total)) / ms,
        .connections_per_second = @as(f64, @floatFromInt(count)) / (@as(f64, @floatFromInt(total)) / s),
        .p50_ms = percentile(latency, 50) / 1000.0,
        .p99_ms = percentile(latency, 99) / 1000.0,
        .rss_per_connection_kib = @as(f64, @floatFromInt(rss_after -| rss_before)) / 1024.0 / @as(f64, @floatFromInt(count * 2)),
        .cpu_ms_per_connection = @as(f64, @floatFromInt(cpu)) / ms / @as(f64, @floatFromInt(count)),
    });
}

/// Connects one pair at a time, so each latency is measured alone and warm.
fn connectSerial(gpa: std.mem.Allocator, io: Io, certificate: *rtc.Certificate, count: usize) !void {
    var a: Side = undefined;
    var b: Side = undefined;
    try initSides(gpa, io, &a, &b);
    defer deinitSides(gpa, &a, &b);

    const latency = try gpa.alloc(u64, count);
    defer gpa.free(latency);
    for (latency) |*l| {
        const one = try establish(gpa, &a, &b, certificate, 1);
        defer gpa.free(one);
        l.* = one[0];
        a.runtime.destroyPeer(a.peers.pop().?);
        b.runtime.destroyPeer(b.peers.pop().?);
        _ = a.channels.pop();
    }
    std.mem.sort(u64, latency, {}, std.sort.asc(u64));
    try report("connect-serial", .{
        .connections = count,
        .p50_ms = percentile(latency, 50) / 1000.0,
        .p99_ms = percentile(latency, 99) / 1000.0,
        .max_ms = percentile(latency, 100) / 1000.0,
    });
}

/// Connects, exchanges a message, and destroys a pair `cycles` times in one
/// process, sampling RSS so that growth from churn shows up.
fn churn(gpa: std.mem.Allocator, io: Io, certificate: *rtc.Certificate, cycles: usize) !void {
    threaded_setup = false;
    var a: Side = undefined;
    var b: Side = undefined;
    try initSides(gpa, io, &a, &b);
    defer deinitSides(gpa, &a, &b);

    var samples: [8]u64 = @splat(0);
    var live: [8]i64 = @splat(0);
    var libc: [8]u64 = @splat(0);
    for (0..cycles) |i| {
        const one = try establish(gpa, &a, &b, certificate, 1);
        gpa.free(one);
        a.runtime.destroyPeer(a.peers.pop().?);
        b.runtime.destroyPeer(b.peers.pop().?);
        _ = a.channels.pop();
        const slot = (i + 1) * samples.len / cycles;
        if (slot > 0 and samples[slot - 1] == 0) {
            samples[slot - 1] = process.residentBytes();
            live[slot - 1] = counting.live.load(.monotonic);
            libc[slot - 1] = process.libcLiveBytes();
        }
    }
    try report("churn", .{
        .cycles = cycles,
        .rss_kib_1 = samples[0] / 1024,
        .rss_kib_2 = samples[1] / 1024,
        .rss_kib_3 = samples[2] / 1024,
        .rss_kib_4 = samples[3] / 1024,
        .rss_kib_5 = samples[4] / 1024,
        .rss_kib_6 = samples[5] / 1024,
        .rss_kib_7 = samples[6] / 1024,
        .rss_kib_8 = samples[7] / 1024,
        .zig_live_kib_1 = @divTrunc(live[0], 1024),
        .zig_live_kib_4 = @divTrunc(live[3], 1024),
        .zig_live_kib_8 = @divTrunc(live[7], 1024),
        .libc_live_kib_1 = libc[0] / 1024,
        .libc_live_kib_4 = libc[3] / 1024,
        .libc_live_kib_8 = libc[7] / 1024,
    });
}

fn report(comptime workload: []const u8, values: anytype) !void {
    var buffer: [1024]u8 = undefined;
    var w: Io.Writer = .fixed(&buffer);
    try w.print("{{\"implementation\":\"{s}\",\"workload\":\"{s}\"", .{ implementation, workload });
    inline for (@typeInfo(@TypeOf(values)).@"struct".field_names) |name| {
        try w.print(",\"{s}\":", .{name});
        const value = @field(values, name);
        switch (@typeInfo(@TypeOf(value))) {
            .float, .comptime_float => try w.print("{d:.3}", .{value}),
            .pointer => try w.print("\"{s}\"", .{value}),
            else => try w.print("{}", .{value}),
        }
    }
    try w.writeAll("}\n");
    try Io.File.stdout().writeStreamingAll(output_io, w.buffered());
}

/// The answering side of `soak`: echoes every message and destroys peers
/// once they close. Peers are created on its thread through `Runtime.post`.
const SoakServer = struct {
    runtime: rtc.Runtime,
    stop: std.atomic.Value(bool) = .init(false),
    failures: std.atomic.Value(u64) = .init(0),

    fn run(server: *SoakServer) void {
        const rt = &server.runtime;
        while (!server.stop.load(.acquire)) {
            rt.poll(5 * ms) catch return;
            while (rt.pollEvent()) |e| switch (e.event) {
                .message => |m| {
                    const p = rt.peer(e.peer) orelse continue;
                    p.send(m.channel, m.data, m.binary) catch {};
                },
                .closed => |reason| {
                    if (reason != .closed) _ = server.failures.fetchAdd(1, .monotonic);
                    rt.destroyPeer(e.peer);
                },
                else => {},
            };
        }
    }
};

/// Answers one offer on the server's thread.
const Answer = struct {
    task: rtc.Runtime.Task = .{ .run = run },
    config: rtc.Peer.Config,
    offer: []const u8,
    buffer: [8192]u8 = undefined,
    len: usize = 0,
    failed: bool = false,
    done: std.atomic.Value(bool) = .init(false),

    fn run(task: *rtc.Runtime.Task, rt: *rtc.Runtime) void {
        const a: *Answer = @fieldParentPtr("task", task);
        a.answer(rt) catch {
            a.failed = true;
        };
        a.done.store(true, .release);
    }

    fn answer(a: *Answer, rt: *rtc.Runtime) !void {
        const handle = try rt.createPeer(a.config, .{});
        errdefer rt.destroyPeer(handle);
        const p = rt.peer(handle).?;
        try p.setRemoteDescription(rt.now(), .offer, a.offer);
        var w: Io.Writer = .fixed(&a.buffer);
        try p.createAnswer(rt.now(), &w);
        a.len = w.buffered().len;
    }
};

fn openSoak(client: *rtc.Runtime, server: *rtc.Runtime, config: rtc.Peer.Config, c: *SoakConnection) !void {
    c.* = .{};
    const handle = try client.createPeer(config, .{ .dedicated_socket = true });
    errdefer client.destroyPeer(handle);
    const p = client.peer(handle).?;
    c.channels = .{
        try p.createChannel(.{ .label = "ReliableDataChannel" }),
        try p.createChannel(.{ .label = "UnreliableDataChannel", .ordered = false, .max_retransmits = 0 }),
    };
    var offer: [8192]u8 = undefined;
    var w: Io.Writer = .fixed(&offer);
    try p.createOffer(client.now(), &w);
    var answer: Answer = .{ .config = config, .offer = w.buffered() };
    server.post(&answer.task);
    // Only the server's thread works on this; polling here would drop events.
    while (!answer.done.load(.acquire)) std.Thread.yield() catch {};
    if (answer.failed) return error.AnswerFailed;
    try p.setRemoteDescription(client.now(), .answer, answer.buffer[0..answer.len]);
    c.handle = handle;
}

const SoakConnection = struct {
    handle: ?rtc.Runtime.Handle = null,
    channels: [2]rtc.Peer.Channel = undefined,
    sent: u64 = 0,
    expected: u64 = 0,
    unreliable_sent: u64 = 0,
};

/// Sustained traffic over `count` connections for `seconds`, with one
/// connection replaced every second. Reliable messages are checked for loss,
/// order, and content; a JSON line is printed every minute.
fn soak(gpa: std.mem.Allocator, io: Io, certificate: *rtc.Certificate, seconds: u64, count: usize) !void {
    const loopback: rtc.IpAddress = .{ .ip4 = .loopback(0) };
    var client: rtc.Runtime = undefined;
    try client.init(gpa, io, .{ .bind = loopback });
    defer client.deinit();
    var server: SoakServer = .{ .runtime = undefined };
    try server.runtime.init(gpa, io, .{ .bind = loopback });
    defer server.runtime.deinit();
    const thread = try std.Thread.spawn(.{}, SoakServer.run, .{&server});
    defer {
        server.stop.store(true, .release);
        thread.join();
    }

    const connections = try gpa.alloc(SoakConnection, count);
    defer gpa.free(connections);
    for (connections) |*c| c.* = .{};
    const config = peerConfig(certificate);

    var stats: struct {
        reliable: u64 = 0,
        unreliable: u64 = 0,
        lost_or_reordered: u64 = 0,
        corrupt: u64 = 0,
        failures: u64 = 0,
        replaced: u64 = 0,
    } = .{};
    var message: [1024]u8 = undefined;

    var closing: std.ArrayList(rtc.Runtime.Handle) = .empty;
    defer closing.deinit(gpa);
    for (connections) |*c| try openSoak(&client, &server.runtime, config, c);
    const start = client.now();
    var next_report = start + 60 * s;
    var next_churn = start + 1 * s;
    var churn_index: usize = 0;
    var next_send = start;
    const cpu_start = process.cpuTime();
    while (client.now() - start < seconds * s) {
        const now = client.now();
        if (now >= next_churn) {
            next_churn = now + 1 * s;
            const c = &connections[churn_index % count];
            churn_index += 1;
            if (c.handle) |h| {
                client.peer(h).?.close(now);
                try closing.append(gpa, h);
                stats.replaced += 1;
            }
            try openSoak(&client, &server.runtime, config, c);
        }

        // Each connection sends about 50 reliable 1 KiB messages and 100
        // small unreliable ones per second.
        const send_now = now >= next_send;
        if (send_now) next_send = now + 20 * ms;
        for (connections) |*c| {
            const h = c.handle orelse continue;
            const p = client.peer(h) orelse continue;
            if (!send_now or p.getState() != .connected) continue;
            std.mem.writeInt(u64, message[0..8], c.sent, .little);
            @memset(message[8..], @truncate(c.sent));
            if (p.send(c.channels[0], &message, true)) {
                c.sent += 1;
            } else |_| {}
            for (0..2) |_| {
                p.send(c.channels[1], message[0..100], true) catch {};
                c.unreliable_sent += 1;
            }
        }

        try client.poll(1 * ms);
        while (client.pollEvent()) |e| switch (e.event) {
            .message => |m| {
                const c = for (connections) |*c| {
                    if (c.handle != null and c.handle.? == e.peer) break c;
                } else continue;
                if (m.data.len == 100) {
                    stats.unreliable += 1;
                    continue;
                }
                if (m.data.len != message.len) {
                    stats.corrupt += 1;
                    continue;
                }
                const seq = std.mem.readInt(u64, m.data[0..8], .little);
                if (seq != c.expected) stats.lost_or_reordered += 1;
                c.expected = seq + 1;
                if (!std.mem.allEqual(u8, m.data[8..], @truncate(seq))) stats.corrupt += 1;
                stats.reliable += 1;
            },
            .closed => |reason| {
                if (reason != .closed) stats.failures += 1;
                if (std.mem.indexOfScalar(rtc.Runtime.Handle, closing.items, e.peer)) |i| {
                    _ = closing.swapRemove(i);
                    client.destroyPeer(e.peer);
                }
            },
            else => {},
        };

        if (client.now() >= next_report) {
            next_report += 60 * s;
            const elapsed = client.now() - start;
            const memory = process.memory();
            try report("soak", .{
                .elapsed_s = elapsed / s,
                .connections = count,
                .replaced = stats.replaced,
                .reliable_received = stats.reliable,
                .unreliable_received = stats.unreliable,
                .lost_or_reordered = stats.lost_or_reordered,
                .corrupt = stats.corrupt,
                .client_failures = stats.failures,
                .closing = closing.items.len,
                .server_failures = server.failures.load(.monotonic),
                .rss_kib = process.residentBytes() / 1024,
                .zig_live_kib = @divTrunc(counting.live.load(.monotonic), 1024),
                .libc_live_kib = process.libcLiveBytes() / 1024,
                .mbedtls_live_kib = rtc.dtls.nativeAllocatedBytes() / 1024,
                .anonymous_kib = memory.anonymous / 1024,
                .anon_huge_kib = memory.anon_huge / 1024,
                .private_dirty_kib = memory.private_dirty / 1024,
                .file_kib = (memory.rss -| memory.anonymous) / 1024,
                .threads = memory.threads,
                .cpu_percent = @as(f64, @floatFromInt(process.cpuTime() - cpu_start)) / @as(f64, @floatFromInt(elapsed)) * 100.0,
            });
        }
    }
}

/// Polls a runtime on a thread of its own. Its attached peers deliver to
/// their connections, so the events left here need no handling.
const Driver = struct {
    runtime: *rtc.Runtime,
    stop: std.atomic.Value(bool) = .init(false),
    thread: std.Thread = undefined,

    fn start(d: *Driver) !void {
        d.thread = try std.Thread.spawn(.{}, run, .{d});
    }

    fn finish(d: *Driver) void {
        d.stop.store(true, .release);
        d.thread.join();
    }

    fn run(d: *Driver) void {
        while (!d.stop.load(.acquire)) {
            d.runtime.poll(5 * ms) catch return;
            while (d.runtime.pollEvent()) |_| {}
        }
    }
};

/// Sends `data` from an application thread, sleeping on the connection
/// while its queue is full. Returns how often it had to wait.
fn sendBlocking(c: *rtc.Connection, channel: rtc.Peer.Channel, data: []const u8) !u64 {
    var waits: u64 = 0;
    while (true) {
        const token = c.prepare();
        c.send(channel, data, true) catch |err| switch (err) {
            error.WouldBlock => {
                waits += 1;
                try c.wait(token, .{ .duration = .{ .raw = .fromMilliseconds(100), .clock = .awake } });
                continue;
            },
            else => return err,
        };
        return waits;
    }
}

/// Echoes every message back from an application thread.
const ConnectionEcho = struct {
    c: *rtc.Connection,
    stop: std.atomic.Value(bool) = .init(false),

    fn run(e: *ConnectionEcho) void {
        var copy: [64 * 1024]u8 = undefined;
        while (!e.stop.load(.acquire)) {
            const token = e.c.prepare();
            while (e.c.receive()) |event| switch (event) {
                .message => |m| {
                    const len = @min(m.data.len, copy.len);
                    @memcpy(copy[0..len], m.data[0..len]);
                    _ = sendBlocking(e.c, m.channel, copy[0..len]) catch return;
                },
                .closed => return,
                else => {},
            };
            e.c.wait(token, .{ .duration = .{ .raw = .fromMilliseconds(10), .clock = .awake } }) catch return;
        }
    }
};

/// 64-byte round trips between application threads through `Connection`:
/// each hop crosses from an application thread to a runtime thread and back.
fn connectionRtt(gpa: std.mem.Allocator, io: Io, certificate: *rtc.Certificate, count: usize) !void {
    var a: Side = undefined;
    var b: Side = undefined;
    try initSides(gpa, io, &a, &b);
    defer deinitSides(gpa, &a, &b);
    gpa.free(try establish(gpa, &a, &b, certificate, 1));
    const ca = try a.runtime.attach(a.peers.items[0], .{});
    defer ca.release();
    const cb = try b.runtime.attach(b.peers.items[0], .{});
    defer cb.release();

    var drivers: [2]Driver = .{ .{ .runtime = &a.runtime }, .{ .runtime = &b.runtime } };
    for (&drivers) |*d| try d.start();
    defer for (&drivers) |*d| d.finish();
    var echo: ConnectionEcho = .{ .c = cb };
    const echo_thread = try std.Thread.spawn(.{}, ConnectionEcho.run, .{&echo});
    defer {
        echo.stop.store(true, .release);
        echo_thread.join();
    }

    const channel = a.channels.items[0][0];
    const samples = try gpa.alloc(u64, count);
    defer gpa.free(samples);
    var message: [64]u8 = @splat(0);
    const cpu_start = process.cpuTime();
    for (0..count + 200) |i| {
        std.mem.writeInt(u64, message[0..8], i, .little);
        const sent = a.runtime.now();
        _ = try sendBlocking(ca, channel, &message);
        wait: while (true) {
            const token = ca.prepare();
            while (ca.receive()) |event| {
                if (event == .message and std.mem.readInt(u64, event.message.data[0..8], .little) == i) break :wait;
            }
            try ca.wait(token, .{ .duration = .{ .raw = .fromSeconds(1), .clock = .awake } });
        }
        if (i >= 200) samples[i - 200] = a.runtime.now() - sent;
    }
    const cpu = process.cpuTime() - cpu_start;
    std.mem.sort(u64, samples, {}, std.sort.asc(u64));
    try report("connection-rtt", .{
        .count = count,
        .p50_us = percentile(samples, 50),
        .p95_us = percentile(samples, 95),
        .p99_us = percentile(samples, 99),
        .p999_us = percentile(samples, 99.9),
        .cpu_us_per_round_trip = @as(f64, @floatFromInt(cpu)) / 1000.0 / @as(f64, @floatFromInt(count)),
    });
}

/// One application thread sends sequenced messages through `Connection`
/// for `seconds`, blocking on backpressure; another receives and checks them.
fn connectionThroughput(gpa: std.mem.Allocator, io: Io, certificate: *rtc.Certificate, size: usize, seconds: u64) !void {
    if (size < 8) return error.Usage;
    var a: Side = undefined;
    var b: Side = undefined;
    try initSides(gpa, io, &a, &b);
    defer deinitSides(gpa, &a, &b);
    gpa.free(try establish(gpa, &a, &b, certificate, 1));
    const ca = try a.runtime.attach(a.peers.items[0], .{});
    defer ca.release();
    const cb = try b.runtime.attach(b.peers.items[0], .{});
    defer cb.release();

    var drivers: [2]Driver = .{ .{ .runtime = &a.runtime }, .{ .runtime = &b.runtime } };
    for (&drivers) |*d| try d.start();
    defer for (&drivers) |*d| d.finish();

    const Receiver = struct {
        c: *rtc.Connection,
        size: usize,
        now: *rtc.Runtime,
        stop: std.atomic.Value(bool) = .init(false),
        received: std.atomic.Value(u64) = .init(0),
        out_of_order: u64 = 0,
        first_at: u64 = 0,
        last_at: u64 = 0,

        fn run(r: *@This()) void {
            while (!r.stop.load(.acquire)) {
                const token = r.c.prepare();
                while (r.c.receive()) |event| {
                    if (event != .message or event.message.data.len != r.size) continue;
                    const seq = r.received.load(.monotonic);
                    if (std.mem.readInt(u64, event.message.data[0..8], .little) != seq) r.out_of_order += 1;
                    r.received.store(seq + 1, .release);
                    r.last_at = r.now.now();
                    if (r.first_at == 0) r.first_at = r.last_at;
                }
                r.c.wait(token, .{ .duration = .{ .raw = .fromMilliseconds(10), .clock = .awake } }) catch return;
            }
        }
    };
    var receiver: Receiver = .{ .c = cb, .size = size, .now = &b.runtime };
    const receiver_thread = try std.Thread.spawn(.{}, Receiver.run, .{&receiver});

    const channel = a.channels.items[0][0];
    const message = try gpa.alloc(u8, size);
    defer gpa.free(message);
    @memset(message, 0x5a);
    const cpu_start = process.cpuTime();
    const start = a.runtime.now();
    var sent: u64 = 0;
    var waits: u64 = 0;
    while (a.runtime.now() - start < seconds * s) : (sent += 1) {
        std.mem.writeInt(u64, message[0..8], sent, .little);
        waits += try sendBlocking(ca, channel, message);
    }
    // Wait for everything accepted to arrive, then stop counting.
    const drain_until = a.runtime.now() + 5 * s;
    while (a.runtime.now() < drain_until and receiver.received.load(.acquire) < sent) try Io.sleep(io, .fromMilliseconds(10), .awake);
    receiver.stop.store(true, .release);
    receiver_thread.join();
    const cpu = process.cpuTime() - cpu_start;

    const received = receiver.received.load(.acquire);
    const elapsed = @as(f64, @floatFromInt(@max(receiver.last_at - receiver.first_at, 1))) / s;
    try report("connection-throughput", .{
        .size = size,
        .sent = sent,
        .received = received,
        .out_of_order = receiver.out_of_order,
        .abandoned = ca.stats().abandoned,
        .messages_per_second = @as(f64, @floatFromInt(received)) / elapsed,
        .mib_per_second = @as(f64, @floatFromInt(received * size)) / elapsed / (1024 * 1024),
        .would_block_waits = waits,
        .cpu_us_per_message = @as(f64, @floatFromInt(cpu)) / 1000.0 / @as(f64, @floatFromInt(@max(received, 1))),
    });
}
