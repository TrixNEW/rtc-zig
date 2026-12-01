//! Thread-safe access to one runtime-owned peer, for applications that send
//! and receive on threads other than the runtime's. Create one with
//! `Runtime.attach`.
//!
//! Protocol state stays on the runtime's thread. A connection only holds two
//! bounded queues, copied into and out of under a per-connection lock:
//!
//! - `send` copies messages into the send queue and returns at once. It
//!   fails with `error.WouldBlock` when the queue cannot take all of them,
//!   and queues nothing in that case. The runtime moves queued messages into
//!   SCTP in order as its send buffer allows. Once accepted, a message goes
//!   to SCTP unless the connection ends first; messages dropped that way are
//!   counted in `stats().abandoned`. `bufferedAmount` covers both queues.
//! - The runtime copies incoming messages and channel events into the
//!   receive queue. When the next message does not fit, it stays in SCTP,
//!   counting against the receive window, until `receive` makes room.
//!   `pauseReceive` stops new messages entirely; what is queued stays
//!   readable. `closed` is returned last, after everything queued.
//!
//! Waiting: `prepare` takes a token, then the caller checks for work
//! (`receive`, or a `send` that would block), and `wait` sleeps until
//! something happened after the token: an event was queued, the send queue
//! drained after a `WouldBlock`, or the connection ended. Any number of
//! threads may wait; spurious returns are possible.
//!
//! Threading: any thread may send, close, pause, and wait. One thread at a
//! time may call `receive`, since the event it returns is borrowed until
//! the next call. The runtime's allocator must be thread-safe, as the
//! last `release` frees the connection on whichever thread makes it.
//!
//! Lifetime: `Runtime.attach` returns the connection with one reference,
//! dropped by `release`. The runtime keeps its own until the peer is
//! destroyed; from then on `send` fails with `error.Closed` while queued
//! events stay readable.

const Connection = @This();

const std = @import("std");
const Peer = @import("Peer.zig");
const Runtime = @import("Runtime.zig");
const Allocator = std.mem.Allocator;

pub const Options = struct {
    /// Bytes of outgoing messages queued ahead of SCTP's own send buffer.
    send_queue: u32 = 512 * 1024,
    /// Bytes of incoming events queued for the application. Must hold the
    /// peer's largest message, `Peer.Config.max_message_size`.
    receive_queue: u32 = 512 * 1024,
};

pub const SendError = error{
    /// The send queue is full; nothing was queued.
    WouldBlock,
    /// The peer has ended or been destroyed.
    Closed,
    /// The channel is not open, or the handle is stale.
    InvalidChannel,
    /// Larger than the remote accepts or than the send queue can ever hold.
    MessageTooLarge,
};

pub const ChannelOpen = struct {
    channel: Peer.Channel,
    label: []const u8,
    protocol: []const u8,
    ordered: bool,
    max_retransmits: ?u16,
    max_lifetime_ms: ?u16,
};

pub const Event = union(enum) {
    connected,
    channel_open: ChannelOpen,
    channel_closed: Peer.Channel,
    /// Borrowed until the next `receive`.
    message: Peer.Message,
    closed: Peer.CloseReason,
};

pub const Stats = struct {
    /// Bytes the send queue uses, including a 16-byte header per message.
    queued: usize,
    /// Bytes SCTP holds until they are acknowledged.
    unacknowledged: usize,
    /// Accepted messages dropped because the connection ended first, or
    /// whose channel closed before they reached SCTP.
    abandoned: u64,
};

const Kind = enum(u8) { padding, message, connected, channel_open, channel_closed, close_channel };

/// Record header in both queues; records are padded to its size.
const Header = extern struct {
    len: u32,
    channel: Peer.Channel,
    kind: Kind,
    flags: packed struct(u8) { binary: bool = false, ordered: bool = false, has_retransmits: bool = false, has_lifetime: bool = false, _: u4 = 0 } = .{},
    label_len: u16 = 0,
    max_retransmits: u16 = 0,
    max_lifetime_ms: u16 = 0,
};

const record_align = @sizeOf(Header);

/// For records that name no channel. Never `undefined`: an undefined field
/// lets the optimizer treat the whole header store as undefined.
const no_channel: Peer.Channel = .{ .index = 0, .generation = 0 };

fn recordSize(len: usize) usize {
    return std.mem.alignForward(usize, @sizeOf(Header) + len, record_align);
}

/// Largest channel event record: a channel_open with the longest label and protocol.
const control_reserve = recordSize(2 * 1024);

/// A byte ring of records. Only the writer moves `tail`, only the reader
/// `head`, both under the connection lock; the reader may read records it
/// owns without the lock, as the writer never touches used space.
const Ring = struct {
    bytes: []align(record_align) u8,
    head: usize = 0,
    tail: usize = 0,
    used: usize = 0,

    fn init(allocator: Allocator, capacity: usize) Allocator.Error!Ring {
        return .{ .bytes = try allocator.alignedAlloc(u8, .fromByteUnits(record_align), std.mem.alignBackward(usize, capacity, record_align)) };
    }

    fn deinit(r: *Ring, allocator: Allocator) void {
        allocator.free(r.bytes);
    }

    /// Size of the largest record that fits now.
    fn room(r: *const Ring) usize {
        if (r.used == 0) return r.bytes.len;
        if (r.used == r.bytes.len) return 0;
        if (r.tail > r.head) return @max(r.bytes.len - r.tail, r.head);
        return r.head - r.tail;
    }

    /// Space for a record of `size` (already padded), or null if it does not fit.
    fn reserve(r: *Ring, size: usize) ?[]align(record_align) u8 {
        if (r.used == 0) {
            r.head = 0;
            r.tail = 0;
        }
        if (size > r.room()) return null;
        if (r.tail >= r.head and r.bytes.len - r.tail < size) {
            const header: *Header = @ptrCast(@alignCast(r.bytes[r.tail..].ptr));
            header.* = .{ .len = 0, .channel = no_channel, .kind = .padding };
            r.used += r.bytes.len - r.tail;
            r.tail = 0;
        }
        const at = r.tail;
        r.tail = (r.tail + size) % r.bytes.len;
        r.used += size;
        return @alignCast(r.bytes[at..][0..size]);
    }

    /// The record `offset` bytes past the head, skipping padding, with the
    /// distance consumed to reach and include it.
    fn peek(r: *const Ring, offset: usize) ?struct { header: *const Header, payload: []const u8, span: usize } {
        if (offset >= r.used) return null;
        var at = (r.head + offset) % r.bytes.len;
        var span: usize = 0;
        var header: *const Header = @ptrCast(@alignCast(r.bytes[at..].ptr));
        if (header.kind == .padding) {
            span = r.bytes.len - at;
            at = 0;
            header = @ptrCast(@alignCast(r.bytes.ptr));
        }
        const size = recordSize(header.len);
        return .{ .header = header, .payload = r.bytes[at + @sizeOf(Header) ..][0..header.len], .span = span + size };
    }

    fn consume(r: *Ring, span: usize) void {
        r.head = (r.head + span) % r.bytes.len;
        r.used -= span;
    }

    fn countMessages(r: *const Ring) usize {
        var n: usize = 0;
        var offset: usize = 0;
        while (r.peek(offset)) |record| : (offset += record.span) n += @intFromBool(record.header.kind == .message);
        return n;
    }
};

allocator: Allocator,
io: std.Io,
refs: std.atomic.Value(u32) = .init(2),
mutex: std.Io.Mutex = .init,

// Guarded by `mutex`.
/// Null once the peer is destroyed; senders must not touch the runtime after.
runtime: ?*Runtime,
outbound: Ring,
inbound: Ring,
/// Inbound bytes of the event `receive` last returned, released on the next call.
borrowed: usize = 0,
/// Per channel index: the open channel's generation, shifted left, plus one.
channels: []u32,
remote_max_message: u64 = 0,
close_reason: ?Peer.CloseReason = null,
close_returned: bool = false,
receive_paused: bool = false,
close_requested: bool = false,
abort_requested: bool = false,
/// The peer has ended; set before its `closed` reaches the queue.
ended: bool = false,
send_blocked: bool = false,
/// The runtime stopped forwarding because the receive queue was full.
held: bool = false,
abandoned: u64 = 0,

// Runtime thread only.
close_deadline: ?u64 = null,

// Fixed at creation.
handle: Runtime.Handle,
/// SCTP's send buffer, which no single message may exceed.
max_outgoing: usize,

scheduled: std.atomic.Value(bool) = .init(false),
task: Runtime.Task = .{ .run = runTask },
sequence: std.atomic.Value(u32) = .init(0),
waiters: std.atomic.Value(u32) = .init(0),
unacknowledged: std.atomic.Value(usize) = .init(0),

/// Called by `Runtime.attach`, which owns one of the two references.
pub fn create(allocator: Allocator, io: std.Io, rt: *Runtime, handle: Runtime.Handle, peer: *const Peer, options: Options) !*Connection {
    if (options.receive_queue < recordSize(peer.config.max_message_size) + control_reserve) return error.ReceiveQueueTooSmall;
    if (options.send_queue < recordSize(0)) return error.SendQueueTooSmall;

    const c = try allocator.create(Connection);
    errdefer allocator.destroy(c);
    var outbound: Ring = try .init(allocator, options.send_queue);
    errdefer outbound.deinit(allocator);
    var inbound: Ring = try .init(allocator, options.receive_queue);
    errdefer inbound.deinit(allocator);
    const channels = try allocator.alloc(u32, peer.config.max_channels);
    @memset(channels, 0);
    // Channels already open were reported through `Runtime.pollEvent`; they
    // can be used at once.
    for (peer.channels.items, 0..) |slot, i| {
        if (slot.used and slot.state == .open) channels[i] = @as(u32, slot.generation) << 1 | 1;
    }
    c.* = .{
        .allocator = allocator,
        .io = io,
        .runtime = rt,
        .outbound = outbound,
        .inbound = inbound,
        .channels = channels,
        .handle = handle,
        .max_outgoing = peer.config.sctp.send_buffer,
        .remote_max_message = peer.remoteMaxMessageSize() orelse 0,
    };
    return c;
}

pub fn release(c: *Connection) void {
    if (c.refs.fetchSub(1, .acq_rel) != 1) return;
    c.outbound.deinit(c.allocator);
    c.inbound.deinit(c.allocator);
    c.allocator.free(c.channels);
    c.allocator.destroy(c);
}

fn lock(c: *Connection) void {
    c.mutex.lockUncancelable(c.io);
}

fn unlock(c: *Connection) void {
    c.mutex.unlock(c.io);
}

pub fn send(c: *Connection, channel: Peer.Channel, data: []const u8, binary: bool) SendError!void {
    return c.sendBatch(channel, &.{data}, binary);
}

/// Queues all of `messages` on `channel`, in order, or none of them.
pub fn sendBatch(c: *Connection, channel: Peer.Channel, messages: []const []const u8, binary: bool) SendError!void {
    var total: usize = 0;
    for (messages) |m| {
        if (m.len > c.max_outgoing) return error.MessageTooLarge;
        total +|= recordSize(m.len);
    }

    c.lock();
    defer c.unlock();
    if (c.runtime == null or c.ended or c.close_requested) return error.Closed;
    if (!c.isOpenLocked(channel)) return error.InvalidChannel;
    for (messages) |m| {
        if (c.remote_max_message != 0 and m.len > c.remote_max_message) return error.MessageTooLarge;
    }
    if (total > c.outbound.bytes.len) return error.MessageTooLarge;
    if (total > c.outbound.bytes.len - c.outbound.used) {
        c.send_blocked = true;
        return error.WouldBlock;
    }
    // Wrap padding can still leave too little contiguous room, so reserve
    // every record before committing to any of them.
    const saved = .{ c.outbound.head, c.outbound.tail, c.outbound.used };
    for (messages) |m| {
        const record = c.outbound.reserve(recordSize(m.len)) orelse {
            c.outbound.head, c.outbound.tail, c.outbound.used = saved;
            c.send_blocked = true;
            return error.WouldBlock;
        };
        const header: *Header = @ptrCast(record.ptr);
        header.* = .{ .len = @intCast(m.len), .channel = channel, .kind = .message, .flags = .{ .binary = binary } };
        @memcpy(record[@sizeOf(Header)..][0..m.len], m);
    }
    c.scheduleLocked();
}

/// Closes `channel` after the messages queued before it.
pub fn closeChannel(c: *Connection, channel: Peer.Channel) SendError!void {
    c.lock();
    defer c.unlock();
    if (c.runtime == null or c.ended or c.close_requested) return error.Closed;
    if (!c.isOpenLocked(channel)) return error.InvalidChannel;
    const record = c.outbound.reserve(recordSize(0)) orelse {
        c.send_blocked = true;
        return error.WouldBlock;
    };
    const header: *Header = @ptrCast(record.ptr);
    header.* = .{ .len = 0, .channel = channel, .kind = .close_channel };
    c.scheduleLocked();
}

/// Closes gracefully once everything queued has reached SCTP; see
/// `Peer.close`. Later sends fail with `error.Closed`. If the queue has
/// not drained within the peer's `close_timeout_ms`, the peer is aborted.
pub fn close(c: *Connection) void {
    c.lock();
    defer c.unlock();
    if (c.runtime == null or c.close_requested) return;
    c.close_requested = true;
    c.scheduleLocked();
}

/// Aborts at once, dropping what is queued; see `Peer.abort`.
pub fn abort(c: *Connection) void {
    c.lock();
    defer c.unlock();
    if (c.runtime == null) return;
    c.abort_requested = true;
    c.scheduleLocked();
}

fn isOpenLocked(c: *const Connection, channel: Peer.Channel) bool {
    if (channel.index >= c.channels.len) return false;
    return c.channels[channel.index] == (@as(u32, channel.generation) << 1 | 1);
}

/// The next event, or null when none is queued. The previous event's data
/// is released.
pub fn receive(c: *Connection) ?Event {
    c.lock();
    defer c.unlock();
    if (c.borrowed != 0) {
        c.inbound.consume(c.borrowed);
        c.borrowed = 0;
        // Wake the runtime once half the queue is free, not for every message.
        if (c.held and c.inbound.used <= c.inbound.bytes.len / 2 and c.runtime != null) {
            c.held = false;
            c.scheduleLocked();
        }
    }
    const record = c.inbound.peek(0) orelse {
        if (c.close_reason) |reason| if (!c.close_returned) {
            c.close_returned = true;
            return .{ .closed = reason };
        };
        return null;
    };
    c.borrowed = record.span;
    const h = record.header;
    return switch (h.kind) {
        .message => .{ .message = .{ .channel = h.channel, .binary = h.flags.binary, .data = record.payload } },
        .connected => .connected,
        .channel_open => .{ .channel_open = .{
            .channel = h.channel,
            .label = record.payload[0..h.label_len],
            .protocol = record.payload[h.label_len..],
            .ordered = h.flags.ordered,
            .max_retransmits = if (h.flags.has_retransmits) h.max_retransmits else null,
            .max_lifetime_ms = if (h.flags.has_lifetime) h.max_lifetime_ms else null,
        } },
        .channel_closed => .{ .channel_closed = h.channel },
        .padding, .close_channel => unreachable,
    };
}

/// Stops new incoming messages; see the file documentation.
pub fn pauseReceive(c: *Connection) void {
    c.setPaused(true);
}

pub fn resumeReceive(c: *Connection) void {
    c.setPaused(false);
}

fn setPaused(c: *Connection, paused: bool) void {
    c.lock();
    defer c.unlock();
    if (c.receive_paused == paused) return;
    c.receive_paused = paused;
    if (c.runtime != null) c.scheduleLocked();
}

/// Bytes accepted by `send` that the remote has not acknowledged yet.
pub fn bufferedAmount(c: *Connection) usize {
    c.lock();
    const queued = c.outbound.used;
    c.unlock();
    return queued + c.unacknowledged.load(.acquire);
}

pub fn stats(c: *Connection) Stats {
    c.lock();
    defer c.unlock();
    return .{ .queued = c.outbound.used, .unacknowledged = c.unacknowledged.load(.acquire), .abandoned = c.abandoned };
}

pub const Token = u32;

pub fn prepare(c: *const Connection) Token {
    return c.sequence.load(.seq_cst);
}

/// Sleeps until something happened after `token` was taken, or `timeout`.
pub fn wait(c: *Connection, token: Token, timeout: std.Io.Timeout) std.Io.Cancelable!void {
    try c.io.checkCancel();
    _ = c.waiters.fetchAdd(1, .seq_cst);
    defer _ = c.waiters.fetchSub(1, .seq_cst);
    try c.io.futexWaitTimeout(u32, &c.sequence.raw, token, timeout);
}

fn signal(c: *Connection) void {
    _ = c.sequence.fetchAdd(1, .seq_cst);
    if (c.waiters.load(.seq_cst) != 0) c.io.futexWake(u32, &c.sequence.raw, std.math.maxInt(u32));
}

/// Asks the runtime to service this connection. Under the lock, so the
/// runtime cannot be detached and freed while the task is posted.
fn scheduleLocked(c: *Connection) void {
    if (c.scheduled.swap(true, .acq_rel)) return;
    _ = c.refs.fetchAdd(1, .monotonic);
    c.runtime.?.post(&c.task);
}

fn runTask(task: *Runtime.Task, rt: *Runtime) void {
    const c: *Connection = @fieldParentPtr("task", task);
    // Cleared before the queues are read, so a later send posts again.
    c.scheduled.store(false, .seq_cst);
    if (c.runtime != null) rt.serviceConnection(c);
    c.release();
}

// Runtime-thread side.

/// Moves queued messages into the peer while SCTP takes them, applies
/// close, abort, and pause requests, and publishes SCTP's backlog.
pub fn pump(c: *Connection, rt: *Runtime, p: *Peer) void {
    c.lock();
    const outbound = c.outbound;
    const abort_requested = c.abort_requested;
    const paused = c.receive_paused;
    c.unlock();

    if (abort_requested) return c.abortPeer(p);

    var consumed: usize = 0;
    var dropped: u64 = 0;
    while (outbound.peek(consumed)) |record| {
        const h = record.header;
        switch (h.kind) {
            .message => p.send(h.channel, record.payload, h.flags.binary) catch |err| switch (err) {
                error.WouldBlock, error.OutOfMemory => break,
                error.InvalidState, error.MessageTooLarge => dropped += 1,
            },
            .close_channel => p.closeChannel(h.channel),
            else => unreachable,
        }
        consumed += record.span;
    }

    var wake = false;
    c.lock();
    if (consumed != 0) {
        c.outbound.consume(consumed);
        wake = c.send_blocked;
        c.send_blocked = false;
    }
    c.abandoned += dropped;
    const close_requested = c.close_requested;
    const drained = c.outbound.used == 0;
    c.unlock();
    if (close_requested) {
        const now = rt.now();
        if (drained) {
            p.close(now);
        } else {
            const deadline = c.close_deadline orelse now + @as(u64, p.config.close_timeout_ms) * std.time.ns_per_ms;
            c.close_deadline = deadline;
            // A remote that stops reading would otherwise hold the close forever.
            if (now >= deadline) return c.abortPeer(p);
        }
    }
    c.unacknowledged.store(p.stats().bytes_unacknowledged, .release);
    if (wake) c.signal();
    syncPause(p, paused);
}

fn abortPeer(c: *Connection, p: *Peer) void {
    p.abort();
    c.lock();
    c.abandoned += c.outbound.countMessages();
    c.outbound.consume(c.outbound.used);
    c.abort_requested = false;
    c.unlock();
    syncPause(p, false);
}

/// A peer that has ended delivers everything it holds even when the
/// application paused receiving, so that `closed` can follow.
fn syncPause(p: *Peer, paused: bool) void {
    if (paused and !peerEnded(p)) p.pauseReceive() else p.resumeReceive();
}

fn peerEnded(p: *const Peer) bool {
    return switch (p.getState()) {
        .closed, .failed => true,
        else => false,
    };
}

/// Returns the peer's next event for the runtime's caller. Messages and
/// channel events are copied into the receive queue instead of, or as well
/// as, being returned; null means nothing more, or the queue is full.
pub fn forward(c: *Connection, p: *Peer) ?Peer.Event {
    var queued = false;
    defer if (queued) c.signal();
    if (peerEnded(p)) {
        c.lock();
        const newly = !c.ended;
        c.ended = true;
        c.unlock();
        if (newly) {
            p.resumeReceive();
            queued = true;
        }
    }
    while (true) {
        c.lock();
        const room = c.inbound.room();
        const paused = c.receive_paused and !c.ended;
        c.unlock();
        if (room < control_reserve) {
            if (c.hold(room)) return null;
            continue;
        }
        // Messages leave room for channel events, so those keep flowing
        // while the application catches up.
        const limit = if (paused or room < control_reserve + @sizeOf(Header)) 0 else room - control_reserve - @sizeOf(Header);
        const event = p.pollEventWithin(limit) orelse {
            if (paused or !p.holdsEvents() or c.hold(room)) return null;
            continue;
        };
        switch (event) {
            .message => |m| {
                c.queue(.{ .len = @intCast(m.data.len), .channel = m.channel, .kind = .message, .flags = .{ .binary = m.binary } }, m.data, "");
                queued = true;
            },
            .connected => {
                c.queue(.{ .len = 0, .channel = no_channel, .kind = .connected }, "", "");
                queued = true;
                return event;
            },
            .channel_open => |ch| {
                const info = p.channelInfo(ch) orelse return event;
                c.lock();
                if (ch.index < c.channels.len) c.channels[ch.index] = @as(u32, ch.generation) << 1 | 1;
                // Channels open before `connected` is reported.
                c.remote_max_message = p.remoteMaxMessageSize() orelse 0;
                c.unlock();
                c.queue(.{
                    .len = @intCast(info.label.len + info.protocol.len),
                    .channel = ch,
                    .kind = .channel_open,
                    .flags = .{ .ordered = info.ordered, .has_retransmits = info.max_retransmits != null, .has_lifetime = info.max_lifetime_ms != null },
                    .label_len = @intCast(info.label.len),
                    .max_retransmits = info.max_retransmits orelse 0,
                    .max_lifetime_ms = info.max_lifetime_ms orelse 0,
                }, info.label, info.protocol);
                queued = true;
                return event;
            },
            .channel_closed => |ch| {
                c.lock();
                if (ch.index < c.channels.len) c.channels[ch.index] = 0;
                c.unlock();
                c.queue(.{ .len = 0, .channel = ch, .kind = .channel_closed }, "", "");
                queued = true;
                return event;
            },
            .closed => |reason| {
                c.lock();
                c.close_reason = reason;
                c.ended = true;
                c.unlock();
                queued = true;
                return event;
            },
            else => return event,
        }
    }
}

/// Marks the runtime as waiting for the application to make room, unless
/// it already has since `seen_room` was read; returns false to retry then.
fn hold(c: *Connection, seen_room: usize) bool {
    c.lock();
    defer c.unlock();
    if (c.inbound.room() != seen_room) return false;
    c.held = true;
    return true;
}

/// Room was checked before the event was taken, and only the runtime adds
/// inbound records, so this cannot fail.
fn queue(c: *Connection, header: Header, first: []const u8, second: []const u8) void {
    c.lock();
    defer c.unlock();
    const record = c.inbound.reserve(recordSize(first.len + second.len)).?;
    const h: *Header = @ptrCast(record.ptr);
    h.* = header;
    @memcpy(record[@sizeOf(Header)..][0..first.len], first);
    @memcpy(record[@sizeOf(Header) + first.len ..][0..second.len], second);
}

/// The peer is gone: refuse further sends, drop what never reached SCTP,
/// wake every waiter, and drop the runtime's reference.
pub fn detach(c: *Connection) void {
    c.lock();
    c.runtime = null;
    c.abandoned += c.outbound.countMessages();
    c.outbound.consume(c.outbound.used);
    if (c.close_reason == null) c.close_reason = .closed;
    c.ended = true;
    c.unlock();
    c.signal();
    c.release();
}

test "ring wraps records and never splits one" {
    var ring: Ring = try .init(std.testing.allocator, 8 * record_align);
    defer ring.deinit(std.testing.allocator);
    const three = recordSize(2 * record_align);
    for (0..2) |_| {
        const r = ring.reserve(three).?;
        @as(*Header, @ptrCast(r.ptr)).* = .{ .len = 2 * record_align, .channel = no_channel, .kind = .message };
    }
    try std.testing.expect(ring.reserve(three) == null);
    try std.testing.expectEqual(@as(usize, 2 * record_align), ring.room());
    ring.consume(ring.peek(0).?.span);
    // Three slots free at the start, two at the end: the record pads to the start.
    const wrapped = ring.reserve(three).?;
    @as(*Header, @ptrCast(wrapped.ptr)).* = .{ .len = 2 * record_align, .channel = no_channel, .kind = .message };
    try std.testing.expectEqual(@intFromPtr(ring.bytes.ptr), @intFromPtr(wrapped.ptr));
    try std.testing.expectEqual(@as(usize, 2), ring.countMessages());
    ring.consume(ring.peek(0).?.span);
    const last = ring.peek(0).?;
    try std.testing.expectEqual(three + 2 * record_align, last.span);
    ring.consume(last.span);
    try std.testing.expectEqual(@as(usize, 0), ring.used);
    try std.testing.expectEqual(ring.bytes.len, ring.room());
}
