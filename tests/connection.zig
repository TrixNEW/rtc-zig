const std = @import("std");
const rtc = @import("rtc");
const testing = std.testing;

const ms = std.time.ns_per_ms;

const World = struct {
    threaded: std.Io.Threaded,
    certificate: rtc.Certificate,
    a: rtc.Runtime,
    b: rtc.Runtime,
    ha: rtc.Runtime.Handle,
    hb: rtc.Runtime.Handle,
    ca: *rtc.Connection,
    cb: *rtc.Connection,
    reliable: rtc.Peer.Channel,
    unreliable: rtc.Peer.Channel,
    stop: std.atomic.Value(bool) = .init(false),
    destroy_b: std.atomic.Value(bool) = .init(false),
    driver: std.Thread = undefined,

    fn io(w: *World) std.Io {
        return w.threaded.io();
    }

    fn init(w: *World, options: rtc.Connection.Options) !void {
        // Callers declare `undefined`, so the defaults are not applied otherwise.
        w.stop = .init(false);
        w.destroy_b = .init(false);
        w.threaded = .init(testing.allocator, .{});
        const io_ = w.io();
        var seed: [32]u8 = undefined;
        try io_.randomSecure(&seed);
        var csprng: std.Random.DefaultCsprng = .init(seed);
        try w.certificate.generate(csprng.random());
        const loopback: rtc.IpAddress = .{ .ip4 = .loopback(0) };
        try w.a.init(testing.allocator, io_, .{ .bind = loopback });
        try w.b.init(testing.allocator, io_, .{ .bind = loopback });

        w.ha = try w.a.createPeer(.{ .certificate = &w.certificate, .seed = undefined }, .{ .dedicated_socket = true });
        w.hb = try w.b.createPeer(.{ .certificate = &w.certificate, .seed = undefined }, .{});
        const a = w.a.peer(w.ha).?;
        const b = w.b.peer(w.hb).?;
        w.reliable = try a.createChannel(.{ .label = "ReliableDataChannel" });
        w.unreliable = try a.createChannel(.{ .label = "UnreliableDataChannel", .ordered = false, .max_retransmits = 0 });

        var offer_buffer: [4096]u8 = undefined;
        var offer: std.Io.Writer = .fixed(&offer_buffer);
        try a.createOffer(w.a.now(), &offer);
        try b.setRemoteDescription(w.b.now(), .offer, offer.buffered());
        var answer_buffer: [4096]u8 = undefined;
        var answer: std.Io.Writer = .fixed(&answer_buffer);
        try b.createAnswer(w.b.now(), &answer);
        try a.setRemoteDescription(w.a.now(), .answer, answer.buffered());

        w.ca = try w.a.attach(w.ha, options);
        w.cb = try w.b.attach(w.hb, options);
        w.driver = try std.Thread.spawn(.{}, drive, .{w});
    }

    fn deinit(w: *World) void {
        w.stop.store(true, .release);
        w.driver.join();
        w.a.deinit();
        w.b.deinit();
        // Connections outlive their runtimes until released.
        w.ca.release();
        w.cb.release();
        w.certificate.deinit();
        w.threaded.deinit();
    }

    /// The runtime thread: polls both runtimes and destroys peers once closed.
    fn drive(w: *World) void {
        while (!w.stop.load(.acquire)) {
            w.a.poll(ms) catch {};
            w.b.poll(ms) catch {};
            for ([_]*rtc.Runtime{ &w.a, &w.b }) |rt| {
                while (rt.pollEvent()) |e| switch (e.event) {
                    .message => @panic("attached peers deliver messages to their connection"),
                    .closed => rt.destroyPeer(e.peer),
                    else => {},
                };
            }
            if (w.destroy_b.swap(false, .acq_rel)) w.b.destroyPeer(w.hb);
        }
    }
};

/// Reads `c`'s events until `channel` opens.
fn waitOpen(c: *rtc.Connection, channel: rtc.Peer.Channel) !void {
    const deadline = std.Io.Timestamp.now(c.io, .awake).addDuration(.fromSeconds(10));
    while (true) {
        const token = c.prepare();
        while (c.receive()) |event| switch (event) {
            .channel_open => |open| if (open.channel.index == channel.index and open.channel.generation == channel.generation) return,
            .closed => return error.Closed,
            else => {},
        };
        try c.wait(token, .{ .deadline = .{ .raw = deadline, .clock = .awake } });
        if (std.Io.Timestamp.now(c.io, .awake).nanoseconds >= deadline.nanoseconds) return error.Timeout;
    }
}

const Sender = struct {
    c: *rtc.Connection,
    channel: rtc.Peer.Channel,
    id: u8,
    count: u32,
    size: usize,
    would_block: u64 = 0,

    fn run(s: *Sender) !void {
        var payload: [4096]u8 = undefined;
        var i: u32 = 0;
        const deadline = std.Io.Timestamp.now(s.c.io, .awake).addDuration(.fromSeconds(60));
        while (i < s.count) {
            if (std.Io.Timestamp.now(s.c.io, .awake).nanoseconds >= deadline.nanoseconds) return error.Timeout;
            payload[0] = s.id;
            std.mem.writeInt(u32, payload[1..5], i, .little);
            @memset(payload[5..s.size], s.id +% @as(u8, @truncate(i)));
            const token = s.c.prepare();
            s.c.send(s.channel, payload[0..s.size], true) catch |err| switch (err) {
                error.WouldBlock => {
                    s.would_block += 1;
                    try s.c.wait(token, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });
                    continue;
                },
                else => return err,
            };
            i += 1;
        }
    }
};

const Receiver = struct {
    c: *rtc.Connection,
    senders: usize,
    expected: u32,
    size: usize,
    pause_every: u32 = 0,
    next: [8]u32 = @splat(0),
    received: u32 = 0,
    closed: ?rtc.Peer.CloseReason = null,

    fn run(r: *Receiver) !void {
        const deadline = std.Io.Timestamp.now(r.c.io, .awake).addDuration(.fromSeconds(60));
        const timeout: std.Io.Timeout = .{ .deadline = .{ .raw = deadline, .clock = .awake } };
        var paused = false;
        while (r.received < r.expected * r.senders) {
            const token = r.c.prepare();
            const event = r.c.receive() orelse {
                if (paused) {
                    r.c.resumeReceive();
                    paused = false;
                }
                try r.c.wait(token, timeout);
                if (std.Io.Timestamp.now(r.c.io, .awake).nanoseconds >= deadline.nanoseconds) return error.Timeout;
                continue;
            };
            switch (event) {
                .message => |m| {
                    if (m.data.len != r.size) continue;
                    const id = m.data[0];
                    const seq = std.mem.readInt(u32, m.data[1..5], .little);
                    try testing.expectEqual(r.next[id], seq);
                    for (m.data[5..]) |byte| try testing.expectEqual(id +% @as(u8, @truncate(seq)), byte);
                    r.next[id] += 1;
                    r.received += 1;
                    if (r.pause_every != 0 and r.received % r.pause_every == 0) {
                        r.c.pauseReceive();
                        paused = true;
                    }
                },
                .closed => |reason| {
                    r.closed = reason;
                    return error.ClosedEarly;
                },
                else => {},
            }
        }
    }
};

test "concurrent senders reach a paused and resumed receiver in order" {
    var w: World = undefined;
    try w.init(.{ .send_queue = 64 * 1024, .receive_queue = 512 * 1024 });
    defer w.deinit();
    try waitOpen(w.ca, w.reliable);

    var receiver: Receiver = .{ .c = w.cb, .senders = 4, .expected = 3000, .size = 1000, .pause_every = 997 };
    var senders: [4]Sender = undefined;
    var threads: [4]std.Thread = undefined;
    for (&senders, &threads, 0..) |*s, *t, i| {
        s.* = .{ .c = w.ca, .channel = w.reliable, .id = @intCast(i), .count = 3000, .size = 1000 };
        t.* = try std.Thread.spawn(.{}, Sender.run, .{s});
    }
    const receiving = try std.Thread.spawn(.{}, Receiver.run, .{&receiver});
    for (threads) |t| t.join();
    receiving.join();
    try testing.expectEqual(@as(u32, 12_000), receiver.received);
    var blocked: u64 = 0;
    for (senders) |s| blocked += s.would_block;
    try testing.expect(blocked > 0);
    try testing.expectEqual(@as(u64, 0), w.ca.stats().abandoned);
}

test "a full send queue refuses at once and bounds what is buffered" {
    var w: World = undefined;
    const send_queue = 128 * 1024;
    try w.init(.{ .send_queue = send_queue });
    defer w.deinit();
    try waitOpen(w.ca, w.reliable);
    w.cb.pauseReceive();

    var payload: [1000]u8 = @splat(7);
    var accepted: usize = 0;
    var refused: usize = 0;
    const until_full = std.Io.Timestamp.now(w.io(), .awake).addDuration(.fromSeconds(2));
    while (std.Io.Timestamp.now(w.io(), .awake).nanoseconds < until_full.nanoseconds) {
        w.ca.send(w.reliable, &payload, true) catch |err| switch (err) {
            error.WouldBlock => {
                refused += 1;
                try std.Io.sleep(w.io(), .fromMicroseconds(200), .awake);
                continue;
            },
            else => return err,
        };
        accepted += 1;
    }
    try testing.expect(refused > 100);
    const sctp = rtc.SctpConfig{};
    try testing.expect(w.ca.bufferedAmount() <= send_queue + sctp.send_buffer);
    try testing.expect(accepted * payload.len <= send_queue + sctp.send_buffer + sctp.receive_buffer * 5 / 4 + 4096);
    const huge = try testing.allocator.alloc(u8, send_queue + 1);
    defer testing.allocator.free(huge);
    try testing.expectError(error.MessageTooLarge, w.ca.send(w.reliable, huge, true));
    try testing.expectError(error.InvalidChannel, w.ca.send(.{ .index = 40, .generation = 0 }, "x", true));

    w.cb.resumeReceive();
    var got: usize = 0;
    const until = std.Io.Timestamp.now(w.io(), .awake).addDuration(.fromSeconds(30));
    while (got < accepted) {
        const token = w.cb.prepare();
        const event = w.cb.receive() orelse {
            try w.cb.wait(token, .{ .deadline = .{ .raw = until, .clock = .awake } });
            if (std.Io.Timestamp.now(w.io(), .awake).nanoseconds >= until.nanoseconds) return error.Timeout;
            continue;
        };
        if (event == .message and event.message.data.len == payload.len) got += 1;
    }
    try testing.expectEqual(accepted, got);
}

test "destroying a peer wakes waiters and ends both sides of the connection" {
    var w: World = undefined;
    try w.init(.{});
    defer w.deinit();
    try waitOpen(w.ca, w.reliable);

    const Waiter = struct {
        fn run(c: *rtc.Connection, closed: *?rtc.Peer.CloseReason) !void {
            while (true) {
                const token = c.prepare();
                while (c.receive()) |event| if (event == .closed) {
                    closed.* = event.closed;
                    return;
                };
                try c.wait(token, .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } });
            }
        }
    };
    var closed_b: ?rtc.Peer.CloseReason = null;
    var closed_a: ?rtc.Peer.CloseReason = null;
    const tb = try std.Thread.spawn(.{}, Waiter.run, .{ w.cb, &closed_b });
    const ta = try std.Thread.spawn(.{}, Waiter.run, .{ w.ca, &closed_a });
    try std.Io.sleep(w.io(), .fromMilliseconds(20), .awake);
    w.destroy_b.store(true, .release);
    tb.join();
    try testing.expect(closed_b != null);
    try testing.expectError(error.Closed, w.cb.send(w.reliable, "late", true));

    w.ca.abort();
    ta.join();
    try testing.expect(closed_a != null);
    try testing.expectError(error.Closed, w.ca.send(w.reliable, "late", true));
}

test "channel close rejects subsequent sends without closing the other channel" {
    var w: World = undefined;
    try w.init(.{});
    defer w.deinit();
    try waitOpen(w.ca, w.unreliable);
    try w.ca.send(w.reliable, "last", true);
    try w.ca.closeChannel(w.reliable);
    try testing.expectError(error.InvalidChannel, w.ca.send(w.reliable, "late", true));
    try testing.expectError(error.InvalidChannel, w.ca.closeChannel(w.reliable));
    try w.ca.send(w.unreliable, "still open", true);
    const deadline = std.Io.Timestamp.now(w.io(), .awake).addDuration(.fromSeconds(5));
    var received = false;
    while (true) {
        const token = w.cb.prepare();
        while (w.cb.receive()) |event| switch (event) {
            .message => |m| if (std.mem.eql(u8, m.data, "last")) {
                try testing.expect(!received);
                received = true;
            },
            .channel_closed => {
                try testing.expect(received);
                try testing.expectEqual(0, w.ca.stats().abandoned);
                return;
            },
            .closed => return error.Closed,
            else => {},
        };
        if (std.Io.Timestamp.now(w.io(), .awake).nanoseconds >= deadline.nanoseconds) return error.Timeout;
        try w.cb.wait(token, .{ .deadline = .{ .raw = deadline, .clock = .awake } });
    }
}

test "close delivers everything queued before it" {
    var w: World = undefined;
    try w.init(.{ .send_queue = 32 * 1024 });
    defer w.deinit();
    try waitOpen(w.ca, w.reliable);

    var receiver: Receiver = .{ .c = w.cb, .senders = 1, .expected = 2000, .size = 1500 };
    const receiving = try std.Thread.spawn(.{}, Receiver.run, .{&receiver});
    var sender: Sender = .{ .c = w.ca, .channel = w.reliable, .id = 0, .count = 2000, .size = 1500 };
    try sender.run();
    w.ca.close();
    try testing.expectError(error.Closed, w.ca.send(w.reliable, "after close", true));
    receiving.join();
    try testing.expectEqual(@as(u32, 2000), receiver.received);

    const deadline = std.Io.Timestamp.now(w.io(), .awake).addDuration(.fromSeconds(10));
    while (true) {
        const token = w.cb.prepare();
        const event = w.cb.receive() orelse {
            try w.cb.wait(token, .{ .deadline = .{ .raw = deadline, .clock = .awake } });
            if (std.Io.Timestamp.now(w.io(), .awake).nanoseconds >= deadline.nanoseconds) return error.Timeout;
            continue;
        };
        if (event == .closed) {
            try testing.expectEqual(rtc.Peer.CloseReason.closed, event.closed);
            break;
        }
    }
    try testing.expectEqual(@as(u64, 0), w.ca.stats().abandoned);
}

/// Reads `c` until `closed`, counting messages of `size` before it.
fn drainUntilClosed(c: *rtc.Connection, size: usize, seconds: i64) !struct { messages: usize, reason: rtc.Peer.CloseReason } {
    const deadline = std.Io.Timestamp.now(c.io, .awake).addDuration(.fromSeconds(seconds));
    var messages: usize = 0;
    while (true) {
        const token = c.prepare();
        while (c.receive()) |event| switch (event) {
            .message => |m| messages += @intFromBool(m.data.len == size),
            .closed => |reason| return .{ .messages = messages, .reason = reason },
            else => {},
        };
        try c.wait(token, .{ .deadline = .{ .raw = deadline, .clock = .awake } });
        if (std.Io.Timestamp.now(c.io, .awake).nanoseconds >= deadline.nanoseconds) return error.Timeout;
    }
}

test "batches are all or nothing and never larger than the queue" {
    var w: World = undefined;
    const send_queue = 8 * 1024;
    try w.init(.{ .send_queue = send_queue });
    defer w.deinit();
    try waitOpen(w.ca, w.reliable);
    w.cb.pauseReceive();

    const part: [3000]u8 = @splat(1);
    try testing.expectError(error.MessageTooLarge, w.ca.sendBatch(w.reliable, &.{ &part, &part, &part }, true));
    while (true) {
        const before = w.ca.stats().queued;
        w.ca.sendBatch(w.reliable, &.{ &part, &part }, true) catch |err| {
            try testing.expectEqual(error.WouldBlock, err);
            try testing.expect(w.ca.stats().queued <= before);
            break;
        };
    }
}

test "a paused receiver still sees the remote end, after what it sent" {
    var w: World = undefined;
    try w.init(.{});
    defer w.deinit();
    try waitOpen(w.ca, w.reliable);
    w.cb.pauseReceive();
    var sender: Sender = .{ .c = w.ca, .channel = w.reliable, .id = 0, .count = 20, .size = 700 };
    try sender.run();
    try std.Io.sleep(w.io(), .fromMilliseconds(200), .awake);
    w.ca.abort();
    const result = try drainUntilClosed(w.cb, 700, 20);
    try testing.expectEqual(@as(usize, 20), result.messages);
    try testing.expectError(error.Closed, w.cb.send(w.reliable, "late", true));
}

test "close gives up on a remote that stops reading" {
    var w: World = undefined;
    try w.init(.{ .send_queue = 256 * 1024 });
    defer w.deinit();
    try waitOpen(w.ca, w.reliable);
    w.cb.pauseReceive();
    var payload: [1000]u8 = @splat(3);
    const until = std.Io.Timestamp.now(w.io(), .awake).addDuration(.fromSeconds(2));
    while (std.Io.Timestamp.now(w.io(), .awake).nanoseconds < until.nanoseconds) {
        w.ca.send(w.reliable, &payload, true) catch |err| switch (err) {
            error.WouldBlock => try std.Io.sleep(w.io(), .fromMilliseconds(1), .awake),
            else => return err,
        };
    }
    try testing.expect(w.ca.stats().unacknowledged > 0);
    w.ca.close();
    const result = try drainUntilClosed(w.ca, 0, 60);
    try testing.expectEqual(rtc.Peer.CloseReason.timeout, result.reason);
}

/// Reads everything `c` receives until `stop` is set.
fn discard(c: *rtc.Connection, stop: *std.atomic.Value(bool)) !void {
    while (!stop.load(.acquire)) {
        const token = c.prepare();
        while (c.receive()) |_| {}
        try c.wait(token, .{ .duration = .{ .raw = .fromMilliseconds(20), .clock = .awake } });
    }
}

test "a reliable backlog never blocks the unreliable channel" {
    var w: World = undefined;
    try w.init(.{});
    defer w.deinit();
    try waitOpen(w.ca, w.reliable);
    try waitOpen(w.ca, w.unreliable);
    w.cb.pauseReceive();

    var bulk: [4000]u8 = @splat(5);
    var refused: usize = 0;
    const until = std.Io.Timestamp.now(w.io(), .awake).addDuration(.fromMilliseconds(500));
    while (std.Io.Timestamp.now(w.io(), .awake).nanoseconds < until.nanoseconds) {
        w.ca.send(w.reliable, &bulk, true) catch |err| switch (err) {
            error.WouldBlock => {
                refused += 1;
                try std.Io.sleep(w.io(), .fromMicroseconds(200), .awake);
            },
            else => return err,
        };
    }
    try testing.expect(refused > 0);
    try testing.expect(w.ca.bufferedAmountOf(w.reliable) > 0);
    for (0..200) |_| try w.ca.send(w.unreliable, "movement", true);
    try testing.expectEqual(@as(u64, 0), w.ca.stats().abandoned);
}

test "a blocked sender wakes once the remote acknowledges, with no other traffic" {
    var w: World = undefined;
    try w.init(.{ .send_queue = 64 * 1024 });
    defer w.deinit();
    try waitOpen(w.ca, w.reliable);
    var stop: std.atomic.Value(bool) = .init(false);
    const reader = try std.Thread.spawn(.{}, discard, .{ w.cb, &stop });
    defer reader.join();
    defer stop.store(true, .release);

    var payload: [8000]u8 = @splat(9);
    var rounds: usize = 0;
    while (rounds < 5) {
        const token = w.ca.prepare();
        w.ca.send(w.reliable, &payload, true) catch |err| {
            try testing.expectEqual(error.WouldBlock, err);
            const start = std.Io.Timestamp.now(w.io(), .awake);
            try w.ca.wait(token, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });
            const waited = start.durationTo(std.Io.Timestamp.now(w.io(), .awake));
            try testing.expect(waited.nanoseconds < 4 * std.time.ns_per_s);
            rounds += 1;
            continue;
        };
    }
}

test "batches no channel could ever hold, and the channel limit" {
    var w: World = undefined;
    try w.init(.{ .channel_limit = 16 * 1024 });
    defer w.deinit();
    try waitOpen(w.ca, w.reliable);
    try waitOpen(w.ca, w.unreliable);
    w.cb.pauseReceive();

    const part: [6000]u8 = @splat(2);
    try testing.expectError(error.MessageTooLarge, w.ca.sendBatch(w.reliable, &.{ &part, &part, &part }, true));
    var accepted: u64 = 0;
    const until = std.Io.Timestamp.now(w.io(), .awake).addDuration(.fromSeconds(5));
    while (true) {
        try testing.expect(w.ca.bufferedAmountOf(w.reliable) <= 16 * 1024);
        w.ca.sendBatch(w.reliable, &.{ &part, &part }, true) catch |err| {
            try testing.expectEqual(error.WouldBlock, err);
            break;
        };
        accepted += 2;
        try testing.expect(std.Io.Timestamp.now(w.io(), .awake).nanoseconds < until.nanoseconds);
    }
    try w.ca.send(w.unreliable, &part, true);
    try testing.expect(w.ca.stats().refused >= 1);
    try testing.expectEqual(accepted + 1, w.ca.stats().accepted);
}

test "prefixed batches grow on demand, wake consumers and roll back on refusal" {
    const Counter = struct {
        fn notify(ctx: *anyopaque) void {
            const count: *std.atomic.Value(u32) = @ptrCast(@alignCast(ctx));
            _ = count.fetchAdd(1, .monotonic);
        }
    };
    var calls: std.atomic.Value(u32) = .init(0);
    var w: World = undefined;
    try w.init(.{ .send_queue = 128, .initial_send_queue = 16, .receive_messages = 1, .notify = .{ .context = &calls, .call = Counter.notify } });
    defer w.deinit();
    try waitOpen(w.ca, w.unreliable);
    const batch = [_]rtc.Connection.Parts{
        .{ .prefix = "1", .payload = "hello" }, .{ .prefix = "0", .payload = "world" },
    };
    try testing.expectError(error.MessageTooLarge, w.ca.sendBatchParts(w.reliable, &(batch ++ batch ++ batch), true));
    try testing.expectEqual(0, w.ca.stats().accepted);
    try w.ca.sendBatchParts(w.reliable, &batch, true);
    const deadline = std.Io.Timestamp.now(w.io(), .awake).addDuration(.fromSeconds(5));
    var received: usize = 0;
    while (received < 2) {
        const t = w.cb.prepare();
        if (w.cb.receive()) |e| {
            if (e == .message) {
                try testing.expectEqualStrings(if (received == 0) "1hello" else "0world", e.message.data);
                received += 1;
            }
            continue;
        }
        if (std.Io.Timestamp.now(w.io(), .awake).nanoseconds >= deadline.nanoseconds) return error.Timeout;
        try w.cb.wait(t, .{ .deadline = .{ .raw = deadline, .clock = .awake } });
    }
    try testing.expect(calls.load(.monotonic) > 0);
    try testing.expectEqual(1, w.cb.stats().peak_messages);
}
