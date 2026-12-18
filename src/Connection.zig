//! Thread-safe access to one runtime-owned peer, from `Runtime.attach`.
//! Protocol state stays on the runtime's thread; a connection holds two
//! bounded queues under one lock.
//!
//! - `send` returns at once, or fails with `error.WouldBlock` and queues
//!   nothing. Accepted messages reach SCTP in order unless the connection
//!   ends first, which `stats().abandoned` counts.
//! - Admission is per channel. A send counts against SCTP's `send_buffer`
//!   with the same fair-share rule as `Peer.send`, so a channel with a
//!   backlog never makes another channel's send block, and what the send
//!   queue holds always fits SCTP: no channel waits behind another's.
//! - Incoming messages wait in SCTP, against its receive window, until the
//!   receive queue has room. `pauseReceive` stops new ones; once the peer
//!   ends, everything received is delivered and `closed` comes last.
//! - `prepare`, check for work, then `wait`, which returns once something
//!   happened after the token. Any number of threads may wait.
//! - Any thread may send, close, pause, and wait; one at a time may
//!   `receive`, whose event is borrowed until the next call. The runtime's
//!   allocator must be thread-safe. `release` drops the reference `attach`
//!   returned; once the peer is destroyed sends fail with `error.Closed`
//!   and queued events stay readable.

const Connection = @This();

const std = @import("std");
const Peer = @import("Peer.zig");
const Runtime = @import("Runtime.zig");
const Association = @import("sctp/Association.zig");
const Allocator = std.mem.Allocator;

pub const Notify = struct {
    context: *anyopaque,
    call: *const fn (*anyopaque) void,
};

pub const Options = struct {
    /// Called without the connection lock, on the runtime thread, through detach.
    /// Only wake the consumer here. Do not block or drive the runtime.
    notify: ?Notify = null,
    /// Upper bound on queued application messages, including the borrowed one.
    receive_messages: u32 = std.math.maxInt(u32),
    /// Drop partial-reliability messages that would use this reserve.
    reliable_reserve_bytes: u32 = 0,
    reliable_reserve_messages: u32 = 0,
    /// When nonzero, grow the send ring on demand up to send_queue.
    initial_send_queue: u32 = 0,
    /// Bytes of outgoing records on their way to the runtime's thread. SCTP's
    /// `send_buffer` is what bounds the backlog; this only bounds a burst.
    send_queue: u32 = 512 * 1024,
    /// Bytes of incoming events queued for the application. Must hold the
    /// peer's largest message, `Peer.Config.max_message_size`.
    receive_queue: u32 = 512 * 1024,
    /// Most bytes one channel may have accepted and not yet transmitted;
    /// `bufferedAmountOf` must stay within it. Zero leaves only the fair
    /// share of `send_buffer`.
    channel_limit: u32 = 0,
};

pub const SendError = error{
    OutOfMemory,
    /// The channel's share of the buffers is used up; nothing was queued.
    WouldBlock,
    /// The peer has ended or been destroyed.
    Closed,
    /// The channel is not open, or the handle is stale.
    InvalidChannel,
    /// Larger than the remote accepts, or than one channel can ever have
    /// accepted at once, so retrying cannot help.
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
    receive_pauses: u64,
    dropped_unreliable: u64,
    peak_messages: usize,
    peak_bytes: usize,
    ended: bool,
    terminal_reason: ?Peer.CloseReason,
    /// Bytes the send queue uses, including a 16-byte header per message.
    queued: usize,
    /// Bytes SCTP holds until they are acknowledged.
    unacknowledged: usize,
    /// Messages `send` and `sendBatch` accepted.
    accepted: u64,
    /// Calls that failed with `error.WouldBlock`.
    refused: u64,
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

/// For records that name no channel.
const no_channel: Peer.Channel = .{ .index = 0, .generation = 0 };

fn recordSize(len: usize) usize {
    return std.mem.alignForward(usize, @sizeOf(Header) + len, record_align);
}

/// Largest channel event record: a channel_open with the longest label and protocol.
const control_reserve = recordSize(2 * 1024);

/// What SCTP charges for a message; empty ones travel as one byte.
fn messageCost(len: usize) usize {
    return Association.sendCost(@max(len, 1));
}

/// Send accounting for one channel slot. The queue figures follow the
/// records in `outbound`, whichever generation of the slot they were for.
/// The SCTP figures are the runtime's last look, which only DCEP messages
/// can leave below the truth, so admitting against them does not overfill
/// SCTP.
const ChannelQueue = struct {
    /// The open channel's generation, shifted left, plus one; zero when closed.
    tag: u32 = 0,
    queued_bytes: usize = 0,
    queued_cost: usize = 0,
    sctp: Peer.SendCharge = .{},
};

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
// pump reads a snapshot without the lock. A resize keeps just that allocation
// alive until the reader commits its consumed span.
reading: bool = false,
retired: ?[]align(record_align) u8 = null,
inbound: Ring,
options: Options,
messages: usize = 0,
peak_messages: usize = 0,
peak_bytes: usize = 0,
receive_pauses: u64 = 0,
dropped_unreliable: u64 = 0,
/// Inbound bytes of the event `receive` last returned, released on the next call.
borrowed: usize = 0,
/// Indexed by channel slot.
queues: []ChannelQueue,
/// Sum of `queued_cost` over `queues`.
queued_cost: usize = 0,
unacknowledged: usize = 0,
/// The runtime's last look at SCTP's whole charge, like `ChannelQueue.sctp`.
sctp_charged: usize = 0,
accepted: u64 = 0,
refused: u64 = 0,
remote_max_message: u64 = 0,
close_reason: ?Peer.CloseReason = null,
close_returned: bool = false,
receive_paused: bool = false,
close_requested: bool = false,
abort_requested: bool = false,
/// The peer has ended; set before its `closed` reaches the queue.
terminal_reason: ?Peer.CloseReason = null,
send_blocked: bool = false,
/// The runtime stopped forwarding because the receive queue was full.
held: bool = false,
abandoned: u64 = 0,

// Runtime thread only.
close_deadline: ?u64 = null,

// Fixed at creation.
handle: Runtime.Handle,
/// SCTP's `send_buffer`.
limit: usize,
channel_limit: usize,

scheduled: std.atomic.Value(bool) = .init(false),
task: Runtime.Task = .{ .run = runTask },
sequence: std.atomic.Value(u32) = .init(0),
waiters: std.atomic.Value(u32) = .init(0),

/// Called by `Runtime.attach`, which owns one of the two references.
pub fn create(allocator: Allocator, io: std.Io, rt: *Runtime, handle: Runtime.Handle, peer: *const Peer, options: Options) !*Connection {
    if (options.receive_queue < recordSize(peer.config.max_message_size) + control_reserve) return error.ReceiveQueueTooSmall;
    if (options.receive_messages == 0 or options.reliable_reserve_messages >= options.receive_messages or
        options.reliable_reserve_bytes > options.receive_queue) return error.ReceiveQueueTooSmall;
    const initial = if (options.initial_send_queue == 0) options.send_queue else @min(options.send_queue, options.initial_send_queue);
    if (initial < recordSize(0)) return error.SendQueueTooSmall;

    const c = try allocator.create(Connection);
    errdefer allocator.destroy(c);
    var outbound: Ring = try .init(allocator, initial);
    errdefer outbound.deinit(allocator);
    var inbound: Ring = try .init(allocator, options.receive_queue);
    errdefer inbound.deinit(allocator);
    const queues = try allocator.alloc(ChannelQueue, peer.config.max_channels);
    @memset(queues, .{});
    // Channels already open were reported through `Runtime.pollEvent`; they
    // can be used at once.
    for (peer.channels.items[0..@min(peer.channels.items.len, queues.len)], 0..) |slot, i| {
        if (slot.used and slot.state == .open) queues[i].tag = @as(u32, slot.generation) << 1 | 1;
        queues[i].sctp = peer.channelSendCharge(i);
    }
    c.* = .{
        .allocator = allocator,
        .io = io,
        .runtime = rt,
        .outbound = outbound,
        .inbound = inbound,
        .options = options,
        .queues = queues,
        .sctp_charged = peer.sendCharge().charged,
        .unacknowledged = peer.stats().bytes_unacknowledged,
        .handle = handle,
        .limit = peer.config.sctp.send_buffer,
        .channel_limit = options.channel_limit,
        .remote_max_message = peer.remoteMaxMessageSize() orelse 0,
    };
    return c;
}

pub fn release(c: *Connection) void {
    if (c.refs.fetchSub(1, .acq_rel) != 1) return;
    c.outbound.deinit(c.allocator);
    c.inbound.deinit(c.allocator);
    c.allocator.free(c.queues);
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

/// Queues all of `messages` on `channel`, in order, or none of them. The
/// batch is admitted as a whole, so one larger than a channel can ever have
/// accepted fails with `error.MessageTooLarge` rather than blocking forever.
pub fn sendBatch(c: *Connection, channel: Peer.Channel, messages: []const []const u8, binary: bool) SendError!void {
    return c.enqueue(channel, messages, binary);
}

pub const Parts = struct {
    prefix: []const u8,
    payload: []const u8,

    fn size(m: Parts) usize {
        return m.prefix.len +| m.payload.len;
    }
};

/// Identical admission to sendBatch, with a separate header for each payload.
pub fn sendBatchParts(c: *Connection, channel: Peer.Channel, messages: []const Parts, binary: bool) SendError!void {
    return c.enqueue(channel, messages, binary);
}

fn parts(message: anytype) Parts {
    return if (@TypeOf(message) == Parts) message else .{ .prefix = "", .payload = message };
}

fn enqueue(c: *Connection, channel: Peer.Channel, messages: anytype, binary: bool) SendError!void {
    var bytes: usize = 0;
    var cost: usize = 0;
    var records: usize = 0;
    var largest: usize = 0;
    for (messages) |m| {
        const len = parts(m).size();
        if (len > std.math.maxInt(u32) - 4096) return error.MessageTooLarge;
        largest = @max(largest, len);
        bytes +|= len;
        cost +|= messageCost(len);
        records +|= recordSize(len);
    }

    c.lock();
    defer c.unlock();
    if (c.runtime == null or c.terminal_reason != null or c.close_requested or c.abort_requested) return error.Closed;
    const q = c.queueOf(channel) orelse return error.InvalidChannel;
    if ((c.remote_max_message != 0 and largest > c.remote_max_message) or records > c.options.send_queue or
        cost > Association.largestAdmissible(c.limit) or
        (c.channel_limit != 0 and bytes > c.channel_limit)) return error.MessageTooLarge;

    const unsent = q.queued_bytes + q.sctp.unsent;
    if (!Association.admitsSend(c.limit, c.queued_cost + c.sctp_charged, q.queued_cost + q.sctp.charged, cost) or
        (c.channel_limit != 0 and bytes > c.channel_limit -| unsent)) return c.refuseLocked();
    if (records > c.options.send_queue - c.outbound.used) return c.refuseLocked();
    if (records > c.outbound.room() and c.outbound.bytes.len < std.mem.alignBackward(usize, c.options.send_queue, record_align)) {
        try c.growLocked(records);
    }
    // Wrap padding can still leave too little contiguous room, so reserve
    // every record before committing to any of them.
    const saved = .{ c.outbound.head, c.outbound.tail, c.outbound.used };
    for (messages) |message| {
        const m = parts(message);
        const record = c.outbound.reserve(recordSize(m.size())) orelse {
            c.outbound.head, c.outbound.tail, c.outbound.used = saved;
            return c.refuseLocked();
        };
        const header: *Header = @ptrCast(record.ptr);
        header.* = .{ .len = @intCast(m.size()), .channel = channel, .kind = .message, .flags = .{ .binary = binary } };
        const body = record[@sizeOf(Header)..][0..m.size()];
        @memcpy(body[0..m.prefix.len], m.prefix);
        @memcpy(body[m.prefix.len..], m.payload);
    }
    q.queued_bytes += bytes;
    q.queued_cost += cost;
    c.queued_cost += cost;
    c.accepted += messages.len;
    c.scheduleLocked();
}

fn growLocked(c: *Connection, records: usize) !void {
    const r = &c.outbound;
    const capacity = @min(c.options.send_queue, @max(r.bytes.len *| 2, r.used + records));
    var next: Ring = try .init(c.allocator, capacity);
    next.used = r.used;
    if (r.used != 0 and r.tail <= r.head) {
        // Keep wrap padding in place relative to the head, so the snapshot's
        // consumed span still names the same records after growth.
        next.head = next.bytes.len - (r.bytes.len - r.head);
        next.tail = r.tail;
        @memcpy(next.bytes[next.head..], r.bytes[r.head..]);
        @memcpy(next.bytes[0..r.tail], r.bytes[0..r.tail]);
    } else {
        @memcpy(next.bytes[0..r.used], r.bytes[r.head..][0..r.used]);
        next.tail = r.used;
    }
    if (c.reading and c.retired == null) c.retired = r.bytes else r.deinit(c.allocator);
    r.* = next;
}

fn refuseLocked(c: *Connection) SendError {
    c.send_blocked = true;
    c.refused += 1;
    return error.WouldBlock;
}

/// Closes `channel` after the messages queued before it.
pub fn closeChannel(c: *Connection, channel: Peer.Channel) SendError!void {
    c.lock();
    defer c.unlock();
    if (c.runtime == null or c.terminal_reason != null or c.close_requested or c.abort_requested) return error.Closed;
    const q = c.queueOf(channel) orelse return error.InvalidChannel;
    const record = c.outbound.reserve(recordSize(0)) orelse return c.refuseLocked();
    const header: *Header = @ptrCast(record.ptr);
    header.* = .{ .len = 0, .channel = channel, .kind = .close_channel };
    q.tag = 0;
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

fn queueOf(c: *Connection, channel: Peer.Channel) ?*ChannelQueue {
    if (channel.index >= c.queues.len) return null;
    const q = &c.queues[channel.index];
    return if (q.tag == (@as(u32, channel.generation) << 1 | 1)) q else null;
}

/// Excludes the event currently borrowed by the reader.
pub fn hasPending(c: *Connection) bool {
    c.lock();
    defer c.unlock();
    return c.inbound.used > c.borrowed or (c.close_reason != null and !c.close_returned);
}

/// Releases the previous event and borrows the next, if any.
pub fn receive(c: *Connection) ?Event {
    return c.receiveWithin(std.math.maxInt(usize)) catch unreachable;
}

/// A message larger than the caller's buffer remains queued for retry.
pub fn receiveWithin(c: *Connection, limit: usize) error{NoSpaceLeft}!?Event {
    c.lock();
    defer c.unlock();
    if (c.borrowed != 0) {
        if (c.inbound.peek(0).?.header.kind == .message) c.messages -= 1;
        c.inbound.consume(c.borrowed);
        c.borrowed = 0;
        // Wake the runtime once half the queue is free, not for every message.
        if (c.held and c.inbound.used <= c.inbound.bytes.len / 2 and c.messages <= c.options.receive_messages / 2 and c.runtime != null) {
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
    const h = record.header;
    if (h.kind == .message and record.payload.len > limit) return error.NoSpaceLeft;
    c.borrowed = record.span;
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
    defer c.unlock();
    var bytes = c.unacknowledged;
    for (c.queues) |q| bytes += q.queued_bytes;
    return bytes;
}

/// Bytes accepted on `channel` and not yet transmitted, as of the runtime's
/// last look; WebRTC's `bufferedAmount`. Zero for a channel not open.
pub fn bufferedAmountOf(c: *Connection, channel: Peer.Channel) usize {
    c.lock();
    defer c.unlock();
    const q = c.queueOf(channel) orelse return 0;
    return q.queued_bytes + q.sctp.unsent;
}

pub fn stats(c: *Connection) Stats {
    c.lock();
    defer c.unlock();
    return .{
        .receive_pauses = c.receive_pauses,
        .dropped_unreliable = c.dropped_unreliable,
        .peak_messages = c.peak_messages,
        .peak_bytes = c.peak_bytes,
        .ended = c.terminal_reason != null,
        .terminal_reason = c.terminal_reason,
        .queued = c.outbound.used,
        .unacknowledged = c.unacknowledged,
        .accepted = c.accepted,
        .refused = c.refused,
        .abandoned = c.abandoned,
    };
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
    if (c.options.notify) |notify| notify.call(notify.context);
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
    c.reading = outbound.used != 0;
    const abort_requested = c.abort_requested;
    const paused = c.receive_paused;
    c.unlock();

    if (abort_requested) return c.abortPeer(p);

    // Admission left room in SCTP for everything queued, so nothing here
    // waits behind a busy channel.
    var consumed: usize = 0;
    var dropped: u64 = 0;
    while (outbound.peek(consumed)) |record| {
        const h = record.header;
        switch (h.kind) {
            .message => p.sendAdmitted(h.channel, record.payload, h.flags.binary) catch |err| switch (err) {
                error.OutOfMemory => return c.abortPeer(p),
                error.InvalidState, error.MessageTooLarge => dropped += 1,
            },
            .close_channel => p.closeChannel(h.channel),
            else => unreachable,
        }
        consumed += record.span;
    }

    const unacknowledged = p.stats().bytes_unacknowledged;
    var wake = false;
    c.lock();
    // Publish the SCTP bytes and retire the queue records in one snapshot.
    c.unacknowledged = unacknowledged;
    c.finishReadLocked();
    if (consumed != 0) {
        c.moveToSctpLocked(consumed);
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
    if (wake) c.signal();
    syncPause(p, paused);
}

/// Consumes the first `span` bytes of queued records, which the runtime
/// handed to SCTP, and moves their charge to the SCTP figures until the next
/// `refresh` replaces those with the truth.
fn moveToSctpLocked(c: *Connection, span: usize) void {
    var offset: usize = 0;
    while (offset < span) {
        const record = c.outbound.peek(offset).?;
        offset += record.span;
        const h = record.header;
        if (h.kind != .message) continue;
        const q = &c.queues[h.channel.index];
        const cost = messageCost(h.len);
        q.queued_bytes -= h.len;
        q.queued_cost -= cost;
        c.queued_cost -= cost;
        q.sctp.charged += cost;
        q.sctp.unsent += h.len;
        c.sctp_charged += cost;
    }
    c.outbound.consume(span);
}

fn finishReadLocked(c: *Connection) void {
    c.reading = false;
    if (c.retired) |old| c.allocator.free(old);
    c.retired = null;
}

fn dropQueuedLocked(c: *Connection) void {
    c.finishReadLocked();
    c.abandoned += c.outbound.countMessages();
    c.outbound.consume(c.outbound.used);
    for (c.queues) |*q| {
        q.queued_bytes = 0;
        q.queued_cost = 0;
    }
    c.queued_cost = 0;
}

/// After the runtime has transmitted: SCTP may have cut, freed, or dropped
/// messages since `pump`, so senders get the current figures, and blocked
/// ones a wakeup if anything was freed.
pub fn refresh(c: *Connection, p: *const Peer) void {
    c.lock();
    var freed = false;
    const total = p.sendCharge().charged;
    freed = total < c.sctp_charged;
    c.sctp_charged = total;
    const slots = @min(p.channelSlots(), c.queues.len);
    for (c.queues[0..slots], 0..) |*q, i| {
        const now = p.channelSendCharge(i);
        freed = freed or now.charged < q.sctp.charged or now.unsent < q.sctp.unsent;
        q.sctp = now;
    }
    const wake = freed and c.send_blocked;
    if (wake) c.send_blocked = false;
    c.unlock();
    if (wake) c.signal();
}

fn abortPeer(c: *Connection, p: *Peer) void {
    p.abort();
    c.lock();
    c.dropQueuedLocked();
    c.close_requested = true;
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

/// The peer's next event for the runtime's caller; messages and channel
/// events also go to the receive queue. Null when none or the queue is full.
pub fn forward(c: *Connection, p: *Peer) ?Peer.Event {
    var queued = false;
    defer if (queued) c.signal();
    if (peerEnded(p)) {
        c.lock();
        const newly = c.terminal_reason == null;
        c.terminal_reason = p.close_reason;
        c.unlock();
        if (newly) {
            p.resumeReceive();
            queued = true;
        }
    }
    while (true) {
        c.lock();
        const room = c.receiveRoom();
        const paused = c.receive_paused and c.terminal_reason == null;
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
                if (c.options.reliable_reserve_messages != 0 or c.options.reliable_reserve_bytes != 0) {
                    if (p.channelInfo(m.channel)) |info| {
                        if (info.max_retransmits != null or info.max_lifetime_ms != null) {
                            c.lock();
                            const drop = c.messages >= c.options.receive_messages - c.options.reliable_reserve_messages or
                                c.inbound.bytes.len - c.inbound.used - recordSize(m.data.len) < c.options.reliable_reserve_bytes;
                            if (drop) c.dropped_unreliable +|= 1;
                            c.unlock();
                            if (drop) continue;
                        }
                    }
                }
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
                if (ch.index < c.queues.len) c.queues[ch.index].tag = @as(u32, ch.generation) << 1 | 1;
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
                if (ch.index < c.queues.len) c.queues[ch.index].tag = 0;
                c.unlock();
                c.queue(.{ .len = 0, .channel = ch, .kind = .channel_closed }, "", "");
                queued = true;
                return event;
            },
            .closed => |reason| {
                c.lock();
                c.close_reason = reason;
                c.terminal_reason = reason;
                c.unlock();
                queued = true;
                return event;
            },
            else => return event,
        }
    }
}

fn receiveRoom(c: *Connection) usize {
    return if (c.messages >= c.options.receive_messages) 0 else c.inbound.room();
}

/// Marks the runtime as waiting for the application to make room, unless
/// it already has since `seen_room` was read; returns false to retry then.
fn hold(c: *Connection, seen_room: usize) bool {
    c.lock();
    defer c.unlock();
    if (c.receiveRoom() != seen_room) return false;
    if (!c.held) c.receive_pauses +|= 1;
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
    if (header.kind == .message) {
        c.messages += 1;
        c.peak_messages = @max(c.peak_messages, c.messages);
        c.peak_bytes = @max(c.peak_bytes, c.inbound.used);
    }
    h.* = header;
    @memcpy(record[@sizeOf(Header)..][0..first.len], first);
    @memcpy(record[@sizeOf(Header) + first.len ..][0..second.len], second);
}

/// The peer is gone: refuse further sends, drop what never reached SCTP,
/// wake every waiter, and drop the runtime's reference.
pub fn detach(c: *Connection) void {
    c.lock();
    c.runtime = null;
    c.dropQueuedLocked();
    if (c.close_reason == null) c.close_reason = c.terminal_reason orelse .closed;
    c.terminal_reason = c.close_reason;
    c.unlock();
    c.signal();
    c.release();
}

test "buffered amount counts payload once across the SCTP handoff" {
    var c: Connection = undefined;
    c.io = std.testing.io;
    c.mutex = .init;
    c.outbound = try .init(std.testing.allocator, 128);
    defer c.outbound.deinit(std.testing.allocator);
    const span = recordSize(7);
    const record = c.outbound.reserve(span).?;
    @as(*Header, @ptrCast(record.ptr)).* = .{ .len = 7, .channel = .{ .index = 0, .generation = 1 }, .kind = .message };
    var queues = [_]ChannelQueue{.{ .queued_bytes = 7, .queued_cost = messageCost(7) }};
    c.queues = &queues;
    c.queued_cost = messageCost(7);
    c.sctp_charged = 0;
    c.unacknowledged = 11;
    try std.testing.expectEqual(18, c.bufferedAmount());
    c.moveToSctpLocked(span);
    c.unacknowledged += 7;
    try std.testing.expectEqual(18, c.bufferedAmount());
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
    const wrapped = ring.reserve(three).?;
    @as(*Header, @ptrCast(wrapped.ptr)).* = .{ .len = 2 * record_align, .channel = no_channel, .kind = .message };
    try std.testing.expectEqual(@intFromPtr(ring.bytes.ptr), @intFromPtr(wrapped.ptr));
    try std.testing.expectEqual(@as(usize, 2), ring.countMessages());
    var c: Connection = undefined;
    c.options = .{ .send_queue = 32 * record_align };
    c.allocator = std.testing.allocator;
    c.outbound = ring;
    c.reading = true;
    c.retired = null;
    const snapshot = ring;
    defer c.finishReadLocked();
    try c.growLocked(three);
    ring = c.outbound;
    try c.growLocked(three);
    ring = c.outbound;
    try std.testing.expectEqual(@as(usize, 2), snapshot.countMessages());
    ring.consume(snapshot.peek(0).?.span);
    const last = ring.peek(0).?;
    try std.testing.expectEqual(three + 2 * record_align, last.span);
    ring.consume(last.span);
    try std.testing.expectEqual(@as(usize, 0), ring.used);
    try std.testing.expectEqual(ring.bytes.len, ring.room());
}
