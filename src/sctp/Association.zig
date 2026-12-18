//! A single SCTP association (RFC 9260) as used under DTLS by WebRTC (RFC
//! 8261): one path, no multihoming, with PR-SCTP and stream resets. It is
//! Sans-I/O: feed decrypted packets in, poll packets and events out.
//!
//! Both peers send INIT at once, so the INIT collision rules of RFC 9260
//! section 5.2 are the normal path, not an edge case.

const Association = @This();

const std = @import("std");
const chunk = @import("chunk.zig");
const outbound = @import("outbound.zig");
const inbound = @import("inbound.zig");
const Allocator = std.mem.Allocator;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

const before = chunk.before;
const atOrBefore = chunk.atOrBefore;
const ms = std.time.ns_per_ms;
const s = std.time.ns_per_s;

/// Incoming stream resets reported and not yet polled; more requests wait.
const max_queued_resets = 256;

pub const SendOptions = outbound.Options;
pub const sendCost = outbound.cost;
pub const admitsSend = outbound.admits;
pub const largestAdmissible = outbound.largestAdmissible;

pub const Config = struct {
    port: u16 = 5000,
    remote_port: u16 = 5000,
    /// Streams offered in each direction; per-stream state is allocated lazily.
    max_streams: u16 = 1024,
    receive_buffer: u32 = 1 << 20,
    /// Memory for outgoing messages until they are acknowledged or abandoned,
    /// counting `outbound.cost` per message. One stream gets at most three
    /// quarters, and less while others hold some; see `outbound.admits`.
    send_buffer: u32 = 1 << 20,
    initial_cwnd_mtus: u8 = 10,
    timing: outbound.Timing = .{},
    delayed_ack_ms: u32 = 200,
    max_init_retransmits: u8 = 8,
    max_retransmits: u8 = 10,
    heartbeat_interval_ms: u32 = 30_000,
    /// Announce that packets may skip the CRC32c (RFC 9653), which DTLS
    /// makes redundant. Peers that do not know it ignore it.
    zero_checksum: bool = true,
    /// Offer message interleaving (RFC 8260), so a small message is not stuck
    /// behind a large one on another stream. Used only if the peer offers it.
    interleaving: bool = true,
};

pub const State = enum {
    closed,
    cookie_wait,
    cookie_echoed,
    established,
    shutdown_pending,
    shutdown_sent,
    shutdown_received,
    shutdown_ack_sent,
};

pub const CloseReason = enum { shutdown, aborted, timeout, protocol_error, restarted };

pub const Event = union(enum) {
    established,
    /// The data is borrowed until the next `pollEvent`.
    message: struct { stream: u16, ppid: u32, data: []const u8 },
    /// The peer reset its outgoing stream, which is our incoming one.
    incoming_reset: u16,
    /// Our outgoing stream reset was performed.
    outgoing_reset: u16,
    buffered_amount_low: u16,
    closed: CloseReason,
};

const Cookie = extern struct {
    magic: u32 align(1),
    created: u64 align(1),
    local_tag: u32 align(1),
    peer_tag: u32 align(1),
    local_tsn: u32 align(1),
    peer_tsn: u32 align(1),
    peer_rwnd: u32 align(1),
    peer_outbound: u16 align(1),
    peer_inbound: u16 align(1),
    local_tie: u32 align(1),
    peer_tie: u32 align(1),
    forward_tsn: u8,
    reconfig: u8,
    zero_checksum: u8,
    interleaving: u8,
    iforward_tsn: u8,
    mac: [16]u8,

    const magic_value = 0x52544353;
    const lifetime = 60 * s;
};

const Response = struct { seq: u32, result: chunk.ReconfigResult };

const ReconfigRequest = struct {
    seq: u32,
    last_tsn: u32,
    streams: std.ArrayList(u16),
    retransmit_at: u64 = 0,
    sent: bool = false,
};

allocator: Allocator,
random: std.Random,
config: Config,
state: State = .closed,
close_reason: ?CloseReason = null,
now: u64 = 0,
mtu: usize,
secret: [32]u8,

local_tag: u32 = 0,
peer_tag: u32 = 0,
local_initial_tsn: u32 = 0,
outbound_streams: u16 = 0,
inbound_streams: u16 = 0,
forward_tsn: bool = false,
reconfig: bool = false,
zero_checksum: bool = false,
/// Both sides support I-DATA (RFC 8260), so messages interleave across streams.
interleaving: bool = false,

sender: ?outbound.Sender = null,
receiver: ?inbound.Receiver = null,

/// Retransmission timer for INIT, COOKIE ECHO, and the shutdown chunks.
control_at: ?u64 = null,
control_rto: u64 = 0,
control_attempts: u8 = 0,
cookie_echo: ?[]u8 = null,
control_due: bool = false,
error_count: u8 = 0,
sack_since_t3: bool = false,

sack_needed: bool = false,
sack_at: ?u64 = null,
data_packets: u8 = 0,

heartbeat_at: ?u64 = null,
heartbeat_sent: ?u64 = null,
heartbeat_due: bool = false,
heartbeat_nonce: u64 = 0,

next_request_seq: u32 = 0,
peer_request_seq: u32 = 0,
/// Answers to the peer's last two requests, by sequence number parity, for
/// repeating to a retransmitted one (RFC 6525 section 5.2.1).
answered: [2]?Response = .{ null, null },
request: ?ReconfigRequest = null,
pending_resets: std.ArrayList(u16) = .empty,
/// A RE-CONFIG chunk carries at most two requests, so two answers can wait.
responses_due: [2]Response = undefined,
responses_due_len: u8 = 0,
deferred_seq: u32 = 0,
deferred_streams: [64]u16 = undefined,
deferred_stream_count: usize = 0,
/// An incoming reset answered `in_progress` waits for earlier data.
reset_deferred: bool = false,

/// Packets with their own verification tag (INIT ACK, ABORT, SHUTDOWN
/// COMPLETE) that cannot be bundled with anything else.
standalone: std.ArrayList([]u8) = .empty,
heartbeat_acks: std.ArrayList([]u8) = .empty,
cookie_ack_due: bool = false,
shutdown_ack_due: bool = false,

events: std.ArrayList(PendingEvent) = .empty,
event_head: usize = 0,
queued_messages: usize = 0,
/// `incoming_reset` events not yet polled, which bound how many more
/// reset requests are taken while the application is not reading.
queued_resets: usize = 0,

const PendingEvent = union(enum) {
    event: Event,
    message,
};

pub fn init(a: *Association, allocator: Allocator, random: std.Random, config: Config, mtu: usize) void {
    a.* = .{
        .allocator = allocator,
        .random = random,
        .config = config,
        .mtu = mtu,
        .secret = undefined,
    };
    random.bytes(&a.secret);
}

pub fn deinit(a: *Association) void {
    if (a.sender) |*sender| sender.deinit();
    if (a.receiver) |*receiver| receiver.deinit();
    if (a.cookie_echo) |cookie| a.allocator.free(cookie);
    if (a.request) |*r| r.streams.deinit(a.allocator);
    a.pending_resets.deinit(a.allocator);
    for (a.standalone.items) |p| a.allocator.free(p);
    a.standalone.deinit(a.allocator);
    for (a.heartbeat_acks.items) |p| a.allocator.free(p);
    a.heartbeat_acks.deinit(a.allocator);
    a.events.deinit(a.allocator);
    std.crypto.secureZero(u8, &a.secret);
}

pub fn isEstablished(a: *const Association) bool {
    return switch (a.state) {
        .established, .shutdown_pending, .shutdown_received => true,
        else => false,
    };
}

pub fn isClosed(a: *const Association) bool {
    return a.state == .closed and a.local_tag != 0;
}

pub fn hasEvents(a: *const Association) bool {
    return a.event_head < a.events.items.len;
}

/// Size of the message `pollEvent` returns next, or null if the next event
/// is not a message.
pub fn peekMessageSize(a: *const Association) ?usize {
    if (a.event_head == a.events.items.len or a.events.items[a.event_head] != .message) return null;
    const receiver = &(a.receiver orelse return null);
    if (receiver.ready_head == receiver.ready.items.len) return null;
    return receiver.ready.items[receiver.ready_head].len;
}

fn emit(a: *Association, event: Event) void {
    a.events.append(a.allocator, .{ .event = event }) catch {
        if (event != .closed) a.abort();
        return;
    };
    if (event == .incoming_reset) a.queued_resets += 1;
}

/// Events stop at the first message larger than `message_limit`, so nothing
/// behind it is reordered; the held message keeps counting against the
/// receive window, which throttles the remote.
pub fn pollEvent(a: *Association, message_limit: usize) ?Event {
    while (a.event_head < a.events.items.len) {
        const entry = a.events.items[a.event_head];
        if (entry == .message and (a.peekMessageSize() orelse 0) > message_limit) {
            if (a.event_head >= a.events.items.len - a.event_head) {
                a.events.replaceRangeAssumeCapacity(0, a.event_head, &.{});
                a.event_head = 0;
            }
            break;
        }
        a.event_head += 1;
        switch (entry) {
            .event => |event| {
                if (event == .incoming_reset) a.queued_resets -= 1;
                return event;
            },
            .message => {
                a.queued_messages -= 1;
                const delivery = a.receiver.?.pollDelivery() orelse continue;
                return .{ .message = .{ .stream = delivery.stream, .ppid = delivery.ppid, .data = delivery.data } };
            },
        }
    }
    if (a.event_head == a.events.items.len) {
        a.events.clearRetainingCapacity();
        a.event_head = 0;
        a.queued_messages = 0;
        a.queued_resets = 0;
    }
    if (a.receiver) |*receiver| {
        receiver.releaseDelivered();
        // A peer stalled on a closed window probes only every RTO.
        if (a.isEstablished() and receiver.windowUpdateDue(a.mtu)) a.sack_needed = true;
    }
    if (a.sender) |*sender| {
        if (sender.low_events.pop()) |stream| return .{ .buffered_amount_low = stream };
    }
    return null;
}

/// Starts the association by sending INIT. The peer does the same.
pub fn connect(a: *Association, now: u64) void {
    if (a.state != .closed or a.local_tag != 0) return;
    a.now = now;
    a.local_tag = a.nonZeroTag();
    a.local_initial_tsn = a.random.int(u32);
    a.state = .cookie_wait;
    a.control_rto = @as(u64, a.config.timing.rto_initial_ms) * ms;
    a.control_attempts = 0;
    a.control_at = now;
    a.controlTimeout();
}

fn nonZeroTag(a: *Association) u32 {
    while (true) {
        const tag = a.random.int(u32);
        if (tag != 0) return tag;
    }
}

fn header(a: *const Association, tag: u32) chunk.Header {
    return .{ .source_port = a.config.port, .destination_port = a.config.remote_port, .verification_tag = tag };
}

pub fn handlePacket(a: *Association, now: u64, packet: []const u8) Allocator.Error!void {
    a.now = now;
    const head, const chunks = chunk.parsePacket(packet, a.config.zero_checksum) catch return;
    if (head.destination_port != a.config.port or head.source_port != a.config.remote_port) return;

    var it: chunk.Iterator = .{ .bytes = chunks };
    const first = (it.next() catch return) orelse return;

    // Verification tag rules (RFC 9260 section 8.5.1).
    switch (first.type) {
        .init => if (head.verification_tag != 0) return,
        .cookie_echo => {},
        .abort, .shutdown_complete => {
            const reflected = first.flags & 1 != 0;
            const expected = if (reflected) a.peer_tag else a.local_tag;
            if (head.verification_tag != expected or expected == 0) return;
        },
        else => if (head.verification_tag != a.local_tag or a.local_tag == 0) return,
    }

    // INIT must travel alone (RFC 9260 section 6.10).
    if (first.type == .init) {
        if ((it.next() catch return) != null) return;
        return a.handleInit(first);
    }

    it = .{ .bytes = chunks };
    var had_data = false;
    while (it.next() catch return) |c| {
        switch (c.type) {
            .data, .idata => if (try a.handleData(c)) {
                had_data = true;
            },
            .init => return,
            .init_ack => try a.handleInitAck(head, c),
            .cookie_echo => if (!try a.handleCookieEcho(head, c)) return,
            .cookie_ack => a.handleCookieAck(),
            .sack => a.handleSack(c),
            .forward_tsn, .iforward_tsn => try a.handleForwardTsn(c),
            .heartbeat => try a.handleHeartbeat(c),
            .heartbeat_ack => a.handleHeartbeatAck(c),
            .reconfig => try a.handleReconfig(c),
            .shutdown => a.handleShutdown(c),
            .shutdown_ack => try a.handleShutdownAck(),
            .shutdown_complete => if (a.state == .shutdown_ack_sent) a.close(.shutdown),
            .abort => {
                a.close(.aborted);
                return;
            },
            .@"error" => {},
            else => {
                // The two high bits of an unknown type say whether to skip it (RFC 9260 section 3.2).
                if (@backingInt(c.type) & 0x80 == 0) return;
            },
        }
        if (a.state == .closed) return;
    }

    if (had_data) {
        a.data_packets +|= 1;
        if (a.data_packets >= 2 or a.receiver.?.hasGaps()) {
            a.sack_needed = true;
        } else if (a.sack_at == null) {
            a.sack_at = now + @as(u64, a.config.delayed_ack_ms) * ms;
        }
    }
    if (a.receiver) |*receiver| {
        if (!receiver.deferredResetDone()) {
            try receiver.completeDeferred();
            // The replayed chunks may have completed messages.
            a.queueDeliveries();
        }
        // FORWARD-TSN can also complete it, inside `Receiver.forward`.
        if (a.reset_deferred and receiver.deferredResetDone()) a.finishDeferredReset();
    }
    a.startPendingResets();
}

/// Returns whether the chunk was processed, which decides when to SACK.
fn handleData(a: *Association, c: chunk.Chunk) Allocator.Error!bool {
    if (!a.isEstablished() and a.state != .shutdown_sent) return false;
    // Only the negotiated one of DATA and I-DATA may be used (RFC 8260 section 2.2.3).
    if ((c.type == .idata) != a.interleaving) {
        a.protocolError();
        return false;
    }
    const parsed = if (a.interleaving) chunk.Data.parseInterleaved(c) else chunk.Data.parse(c);
    const data = parsed catch {
        a.protocolError();
        return false;
    };
    const receiver = &a.receiver.?;
    if (data.stream >= a.inbound_streams) {
        // Acknowledged so the peer stops retransmitting it (RFC 9260 section 6.5).
        if (try receiver.discard(data.tsn) == .duplicate) a.sack_needed = true;
        return true;
    }
    const outcome = try receiver.receive(data);
    if (outcome == .invalid) {
        a.protocolError();
        return false;
    }
    if (outcome == .duplicate or data.flags.immediate) a.sack_needed = true;
    if (outcome == .accepted) a.queueDeliveries();
    return true;
}

fn queueDeliveries(a: *Association) void {
    const receiver = &a.receiver.?;
    const ready = receiver.ready.items.len - receiver.ready_head;
    while (a.queued_messages < ready) : (a.queued_messages += 1) {
        // The receiver already accepted this TSN. Losing the event would let
        // the sender see an acknowledgement without application delivery.
        a.events.append(a.allocator, .message) catch return a.abort();
    }
}

test "partial reads reopen the window while later messages remain blocked" {
    var random = std.Random.DefaultPrng.init(21);
    var a: Association = undefined;
    a.init(std.testing.allocator, random.random(), .{}, 1200);
    defer a.deinit();
    a.state = .established;
    a.receiver = .init(std.testing.allocator, 10, 16384, false);
    for (0..16) |i| {
        const payload: [960]u8 = @splat(@intCast(i));
        _ = try a.receiver.?.receive(.{
            .flags = .{ .begin = true, .end = true },
            .tsn = @intCast(10 + i),
            .stream = 1,
            .mid = @intCast(i),
            .ppid = 53,
            .payload = &payload,
        });
    }
    a.queueDeliveries();
    a.receiver.?.advertised = a.receiver.?.window();
    for (0..16) |i| {
        if (i == 8) {
            try std.testing.expect(a.pollEvent(0) == null);
            try std.testing.expect(a.sack_needed);
            try std.testing.expect(a.receiver.?.window() >= 8192);
        }
        const m = a.pollEvent(960).?.message;
        try std.testing.expect(std.mem.allEqual(u8, m.data, @intCast(i)));
    }
    try std.testing.expect(a.pollEvent(0) == null);
    try std.testing.expectEqual(16384, a.receiver.?.window());
}

test "an accepted message cannot silently lose its delivery event" {
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var random = std.Random.DefaultPrng.init(21);
    var a: Association = undefined;
    a.init(failing.allocator(), random.random(), .{}, 1200);
    defer a.deinit();
    a.state = .established;
    a.receiver = .init(std.testing.allocator, 10, 4096, false);
    _ = try a.receiver.?.receive(.{
        .flags = .{ .begin = true, .end = true },
        .tsn = 10,
        .stream = 1,
        .mid = 0,
        .ppid = 53,
        .payload = "one",
    });
    a.queueDeliveries();
    try std.testing.expectEqual(.aborted, a.close_reason.?);
}

fn handleInit(a: *Association, c: chunk.Chunk) Allocator.Error!void {
    const peer = chunk.Init.parse(c) catch return;
    switch (a.state) {
        .closed => {
            if (a.local_tag != 0) return;
            // Answer without keeping state; everything needed comes back in the cookie.
            try a.sendInitAck(peer, a.nonZeroTag(), a.random.int(u32), 0, 0);
        },
        .cookie_wait, .cookie_echoed => {
            // RFC 9260 section 5.2.1: answer with the parameters of our own INIT.
            const peer_tie = if (a.state == .cookie_echoed) a.peer_tag else 0;
            try a.sendInitAck(peer, a.local_tag, a.local_initial_tsn, a.local_tag, peer_tie);
        },
        .shutdown_ack_sent => {},
        else => {
            // An INIT here means the peer restarted (RFC 9260 section 5.2.2).
            try a.sendInitAck(peer, a.nonZeroTag(), a.random.int(u32), a.local_tag, a.peer_tag);
        },
    }
}

fn sendInitAck(a: *Association, peer: chunk.Init, tag: u32, tsn: u32, local_tie: u32, peer_tie: u32) Allocator.Error!void {
    var cookie: Cookie = .{
        .magic = Cookie.magic_value,
        .created = a.now,
        .local_tag = tag,
        .peer_tag = peer.initiate_tag,
        .local_tsn = tsn,
        .peer_tsn = peer.initial_tsn,
        .peer_rwnd = peer.a_rwnd,
        .peer_outbound = peer.outbound_streams,
        .peer_inbound = peer.inbound_streams,
        .local_tie = local_tie,
        .peer_tie = peer_tie,
        .forward_tsn = @intFromBool(peer.forward_tsn),
        .reconfig = @intFromBool(peer.reconfig),
        .zero_checksum = @intFromBool(peer.zero_checksum),
        .interleaving = @intFromBool(peer.interleaving),
        .iforward_tsn = @intFromBool(peer.iforward_tsn),
        .mac = undefined,
    };
    cookie.mac = a.cookieMac(&cookie);

    var buffer: [256]u8 = undefined;
    var w: chunk.Writer = .init(&buffer, a.header(peer.initiate_tag));
    try writeInit(&w, .init_ack, a.config, tag, tsn, std.mem.asBytes(&cookie));
    try a.queueStandalone(w.finish());
}

fn cookieMac(a: *const Association, cookie: *const Cookie) [16]u8 {
    var mac: [HmacSha256.mac_length]u8 = undefined;
    HmacSha256.create(&mac, std.mem.asBytes(cookie)[0 .. @sizeOf(Cookie) - 16], &a.secret);
    return mac[0..16].*;
}

fn writeInit(w: *chunk.Writer, kind: chunk.Type, config: Config, tag: u32, tsn: u32, cookie: ?[]const u8) Allocator.Error!void {
    const all = [_]u8{ @backingInt(chunk.Type.forward_tsn), @backingInt(chunk.Type.reconfig), @backingInt(chunk.Type.idata), @backingInt(chunk.Type.iforward_tsn) };
    const extensions = if (config.interleaving) all[0..] else all[0..2];
    const params_len = chunk.parameterLength(extensions.len) + chunk.parameterLength(0) +
        (if (config.zero_checksum) chunk.parameterLength(4) else 0) +
        if (cookie) |k| chunk.parameterLength(k.len) else 0;
    const value = w.chunk(kind, 0, 16 + params_len).?;
    std.mem.writeInt(u32, value[0..4], tag, .big);
    std.mem.writeInt(u32, value[4..8], config.receive_buffer, .big);
    std.mem.writeInt(u16, value[8..10], config.max_streams, .big);
    std.mem.writeInt(u16, value[10..12], config.max_streams, .big);
    std.mem.writeInt(u32, value[12..16], tsn, .big);
    var at: usize = 16;
    at += chunk.writeParameter(value[at..], .supported_extensions, extensions);
    at += chunk.writeParameter(value[at..], .forward_tsn_supported, &.{});
    if (config.zero_checksum) {
        var method: [4]u8 = undefined;
        std.mem.writeInt(u32, &method, chunk.dtls_error_detection, .big);
        at += chunk.writeParameter(value[at..], .zero_checksum_acceptable, &method);
    }
    if (cookie) |k| at += chunk.writeParameter(value[at..], .state_cookie, k);
}

fn queueStandalone(a: *Association, packet: []const u8) Allocator.Error!void {
    // Bound the queue even during an INIT flood.
    if (a.standalone.items.len >= 8) return;
    const copy = try a.allocator.dupe(u8, packet);
    errdefer a.allocator.free(copy);
    try a.standalone.append(a.allocator, copy);
}

fn handleInitAck(a: *Association, head: chunk.Header, c: chunk.Chunk) Allocator.Error!void {
    if (a.state != .cookie_wait or head.verification_tag != a.local_tag) return;
    const peer = chunk.Init.parse(c) catch return;
    const cookie = peer.cookie orelse return;

    a.peer_tag = peer.initiate_tag;
    a.cookie_echo = try a.allocator.dupe(u8, cookie);
    a.state = .cookie_echoed;
    a.control_attempts = 0;
    a.control_rto = @as(u64, a.config.timing.rto_initial_ms) * ms;
    a.control_at = a.now;
    a.controlTimeout();
    try a.establishParameters(peer.initial_tsn, peer.a_rwnd, peer.outbound_streams, peer.inbound_streams, .{
        .forward_tsn = peer.forward_tsn,
        .reconfig = peer.reconfig,
        .interleaving = peer.interleaving,
        .iforward_tsn = peer.iforward_tsn,
        .zero_checksum = peer.zero_checksum,
    });
}

/// Returns false when the rest of the packet must be dropped.
fn handleCookieEcho(a: *Association, head: chunk.Header, c: chunk.Chunk) Allocator.Error!bool {
    if (c.value.len != @sizeOf(Cookie)) return false;
    const cookie = std.mem.bytesToValue(Cookie, c.value[0..@sizeOf(Cookie)]);
    const mac = a.cookieMac(&cookie);
    if (cookie.magic != Cookie.magic_value or !std.crypto.timing_safe.eql([16]u8, mac, cookie.mac)) return false;
    if (head.verification_tag != cookie.local_tag) return false;
    if (a.now -% cookie.created > Cookie.lifetime) return false;

    const has_tcb = a.local_tag != 0;
    if (has_tcb) {
        const same_local = cookie.local_tag == a.local_tag;
        const same_peer = cookie.peer_tag == a.peer_tag;
        if (!same_local and !same_peer and cookie.local_tie == a.local_tag and cookie.peer_tie == a.peer_tag) {
            // Case A: data channels cannot survive a peer restart.
            a.fail(.restarted);
            return false;
        }
        if (!same_local and same_peer and cookie.local_tie == 0 and cookie.peer_tie == 0) return false;
        if (!same_local) return false;
        switch (a.state) {
            .cookie_wait, .cookie_echoed => {},
            // Case D: our COOKIE ACK was lost; answer again, change nothing.
            .established => {
                a.cookie_ack_due = same_peer;
                return same_peer;
            },
            // A replayed cookie must not revive a closed or closing association.
            else => return false,
        }
        // Case B: our tag matches, so adopt the peer's tag from the cookie.
        a.peer_tag = cookie.peer_tag;
    } else {
        a.local_tag = cookie.local_tag;
        a.peer_tag = cookie.peer_tag;
        a.local_initial_tsn = cookie.local_tsn;
    }

    try a.establishParameters(cookie.peer_tsn, cookie.peer_rwnd, cookie.peer_outbound, cookie.peer_inbound, .{
        .forward_tsn = cookie.forward_tsn != 0,
        .reconfig = cookie.reconfig != 0,
        .interleaving = cookie.interleaving != 0,
        .iforward_tsn = cookie.iforward_tsn != 0,
        .zero_checksum = cookie.zero_checksum != 0,
    });
    a.cookie_ack_due = true;
    a.establish();
    return true;
}

const Extensions = struct {
    forward_tsn: bool,
    reconfig: bool,
    interleaving: bool,
    iforward_tsn: bool,
    zero_checksum: bool,
};

fn establishParameters(a: *Association, peer_tsn: u32, peer_rwnd: u32, peer_outbound: u16, peer_inbound: u16, peer: Extensions) Allocator.Error!void {
    if (a.sender != null) return;
    a.outbound_streams = @min(a.config.max_streams, peer_inbound);
    a.inbound_streams = @min(a.config.max_streams, peer_outbound);
    a.interleaving = a.config.interleaving and peer.interleaving;
    // With I-DATA, partial reliability needs I-FORWARD-TSN from both sides (RFC 8260 section 2.3.1).
    a.forward_tsn = if (a.interleaving) peer.iforward_tsn else peer.forward_tsn;
    a.reconfig = peer.reconfig;
    a.zero_checksum = peer.zero_checksum;
    a.next_request_seq = a.local_initial_tsn;
    a.peer_request_seq = peer_tsn;
    a.sender = .init(a.allocator, a.local_initial_tsn, a.mtu, peer_rwnd, a.config.send_buffer, a.config.initial_cwnd_mtus, a.config.timing);
    a.sender.?.partial_reliability = a.forward_tsn;
    a.sender.?.interleaving = a.interleaving;
    a.receiver = .init(a.allocator, peer_tsn, a.config.receive_buffer, a.interleaving);
    a.receiver.?.stream_limit = a.inbound_streams;
}

fn establish(a: *Association) void {
    if (a.isEstablished()) return;
    a.state = .established;
    a.control_at = null;
    a.error_count = 0;
    if (a.cookie_echo) |cookie| {
        a.allocator.free(cookie);
        a.cookie_echo = null;
    }
    a.heartbeat_at = a.now + @as(u64, a.config.heartbeat_interval_ms) * ms;
    a.emit(.established);
}

fn handleCookieAck(a: *Association) void {
    if (a.state == .cookie_echoed) a.establish();
}

fn handleSack(a: *Association, c: chunk.Chunk) void {
    const sender = if (a.sender) |*sender| sender else return;
    const sack = chunk.Sack.parse(c) catch return a.protocolError();
    // A stale SACK, delayed behind newer ones, says nothing about the peer now.
    const fresh = !before(sack.cumulative_tsn, sender.cumulative_ack);
    const progressed = sender.onSack(a.now, &sack) catch return a.protocolError();
    if (progressed) a.error_count = 0;
    if (fresh) a.sack_since_t3 = true;
    a.afterAck();
}

fn afterAck(a: *Association) void {
    switch (a.state) {
        .shutdown_pending => if (a.sender.?.idle()) a.sendShutdown(),
        .shutdown_received => if (a.sender.?.idle()) {
            a.state = .shutdown_ack_sent;
            a.shutdown_ack_due = true;
            a.startControlTimer();
        },
        else => {},
    }
}

fn handleForwardTsn(a: *Association, c: chunk.Chunk) Allocator.Error!void {
    // Data still arrives after our SHUTDOWN, and so must the TSNs it skips.
    if (!a.isEstablished() and a.state != .shutdown_sent) return;
    // I-FORWARD-TSN, when negotiated, replaces FORWARD-TSN; the other kind is
    // a violation (RFC 8260 section 2.3.1).
    const iforward = a.interleaving and a.forward_tsn;
    if (c.type == .iforward_tsn and !iforward) return a.protocolError();
    if (c.type == .forward_tsn and iforward) return a.protocolError();
    if (!a.forward_tsn) return;
    const f = chunk.ForwardTsn.parse(c) catch return a.protocolError();
    try a.receiver.?.forward(&f);
    a.queueDeliveries();
    a.sack_needed = true;
}

fn handleHeartbeat(a: *Association, c: chunk.Chunk) Allocator.Error!void {
    if (a.local_tag == 0 or a.heartbeat_acks.items.len >= 4) return;
    var buffer: [256]u8 = undefined;
    var w: chunk.Writer = .init(&buffer, a.header(a.peer_tag));
    const value = w.chunk(.heartbeat_ack, 0, c.value.len) orelse return;
    @memcpy(value, c.value);
    const packet = try a.allocator.dupe(u8, w.finish());
    errdefer a.allocator.free(packet);
    try a.heartbeat_acks.append(a.allocator, packet);
}

fn handleHeartbeatAck(a: *Association, c: chunk.Chunk) void {
    var params: chunk.ParameterIterator = .{ .bytes = c.value };
    const param = (params.next() catch return) orelse return;
    const kind, const info = param;
    if (kind != .heartbeat_info or info.len != 16) return;
    const sent = std.mem.readInt(u64, info[0..8], .little);
    const nonce = std.mem.readInt(u64, info[8..16], .little);
    if (a.heartbeat_sent != sent or nonce != a.heartbeat_nonce) return;
    a.heartbeat_sent = null;
    a.error_count = 0;
    if (a.sender) |*sender| sender.updateRto(a.now - sent);
}

fn handleShutdown(a: *Association, c: chunk.Chunk) void {
    if (c.value.len < 4) return;
    if (a.sender) |*sender| {
        const sack: chunk.Sack = .{
            .cumulative_tsn = std.mem.readInt(u32, c.value[0..4], .big),
            // The window is unknown here; keep the one the last SACK reported.
            .a_rwnd = @intCast(@min(sender.peer_rwnd + sender.flight_size, std.math.maxInt(u32))),
            .gaps = &.{},
            .duplicates = 0,
            .reports_gaps = false,
        };
        _ = sender.onSack(a.now, &sack) catch return a.protocolError();
    }
    switch (a.state) {
        .established, .shutdown_pending, .shutdown_received => {
            a.state = .shutdown_received;
            if (a.sender.?.idle()) {
                a.state = .shutdown_ack_sent;
                a.shutdown_ack_due = true;
                a.startControlTimer();
            }
        },
        .shutdown_sent => {
            a.state = .shutdown_ack_sent;
            a.shutdown_ack_due = true;
            a.startControlTimer();
        },
        else => {},
    }
}

fn handleShutdownAck(a: *Association) Allocator.Error!void {
    if (a.state != .shutdown_sent and a.state != .shutdown_ack_sent) return;
    var buffer: [16]u8 = undefined;
    var w: chunk.Writer = .init(&buffer, a.header(a.peer_tag));
    _ = w.chunk(.shutdown_complete, 0, 0);
    try a.queueStandalone(w.finish());
    a.close(.shutdown);
}

fn handleReconfig(a: *Association, c: chunk.Chunk) Allocator.Error!void {
    if (!a.isEstablished() or !a.reconfig) return;
    var params: chunk.ParameterIterator = .{ .bytes = c.value };
    while (params.next() catch return) |param| {
        const kind, const value = param;
        switch (kind) {
            .outgoing_reset => try a.handleOutgoingResetRequest(value),
            .incoming_reset => {
                if (value.len < 4) return;
                const seq = std.mem.readInt(u32, value[0..4], .big);
                if (!a.answerRepeated(seq)) a.respond(seq, .denied);
            },
            .reconfig_response => a.handleReconfigResponse(value),
            else => {},
        }
    }
}

/// Answers the next request in sequence, `seq`, and consumes it.
fn respond(a: *Association, seq: u32, result: chunk.ReconfigResult) void {
    a.peer_request_seq +%= 1;
    a.answered[seq & 1] = .{ .seq = seq, .result = result };
    a.queueResponse(.{ .seq = seq, .result = result });
}

fn queueResponse(a: *Association, response: Response) void {
    for (a.responses_due[0..a.responses_due_len]) |*due| {
        if (due.seq == response.seq) {
            due.* = response;
            return;
        }
    }
    if (a.responses_due_len == a.responses_due.len) {
        a.responses_due[0] = a.responses_due[1];
        a.responses_due_len -= 1;
    }
    a.responses_due[a.responses_due_len] = response;
    a.responses_due_len += 1;
}

/// Answers a request that is not the next in sequence: a retransmission gets
/// its answer again, anything else `bad_sequence`. False for the next request.
fn answerRepeated(a: *Association, seq: u32) bool {
    if (seq == a.peer_request_seq) return false;
    if (a.answered[seq & 1]) |*last| {
        if (last.seq == seq) {
            if (last.result == .in_progress and a.receiver.?.deferredResetDone()) last.result = .success_performed;
            a.queueResponse(last.*);
            return true;
        }
    }
    a.queueResponse(.{ .seq = seq, .result = .bad_sequence });
    return true;
}

fn handleOutgoingResetRequest(a: *Association, value: []const u8) Allocator.Error!void {
    if (value.len < 12 or (value.len - 12) % 2 != 0) return;
    const seq = std.mem.readInt(u32, value[0..4], .big);
    const last_tsn = std.mem.readInt(u32, value[8..12], .big);

    if (a.answerRepeated(seq)) return;

    var streams_buffer: [64]u16 = undefined;
    if ((value.len - 12) / 2 > streams_buffer.len) return a.respond(seq, .denied);
    // Streams the peer cannot send on have nothing to reset.
    var count: usize = 0;
    for (0..(value.len - 12) / 2) |i| {
        const id = std.mem.readInt(u16, value[12 + i * 2 ..][0..2], .big);
        if (id >= a.inbound_streams or std.mem.indexOfScalar(u16, streams_buffer[0..count], id) != null) continue;
        streams_buffer[count] = id;
        count += 1;
    }
    const streams = streams_buffer[0..count];

    // Not consumed, so the peer's retry is processed once the earlier reset
    // is done, or the application has read the resets already reported.
    if (a.queued_resets + count > max_queued_resets) return a.queueResponse(.{ .seq = seq, .result = .in_progress });
    if (!a.receiver.?.deferredResetDone()) {
        // Not consumed, so the peer's retry is processed once the earlier reset is done.
        return a.queueResponse(.{ .seq = seq, .result = .in_progress });
    }
    if (try a.receiver.?.requestReset(last_tsn, streams)) {
        a.respond(seq, .success_performed);
        for (streams) |id| a.emit(.{ .incoming_reset = id });
    } else {
        a.respond(seq, .in_progress);
        a.reset_deferred = true;
        a.deferred_seq = seq;
        a.deferred_stream_count = count;
        @memcpy(a.deferred_streams[0..count], streams);
    }
}

fn finishDeferredReset(a: *Association) void {
    for (a.deferred_streams[0..a.deferred_stream_count]) |id| a.emit(.{ .incoming_reset = id });
    a.deferred_stream_count = 0;
    a.reset_deferred = false;
    if (a.answered[a.deferred_seq & 1]) |*last| {
        if (last.seq == a.deferred_seq and last.result == .in_progress) {
            last.result = .success_performed;
            a.queueResponse(last.*);
        }
    }
}

fn handleReconfigResponse(a: *Association, value: []const u8) void {
    if (value.len < 8) return;
    const seq = std.mem.readInt(u32, value[0..4], .big);
    const result: chunk.ReconfigResult = @fromBackingInt(@intCast(std.mem.readInt(u32, value[4..8], .big)));
    const r = if (a.request) |*r| r else return;
    if (r.seq != seq) return;

    switch (result) {
        .in_progress, .in_progress_request => {
            r.retransmit_at = a.now + a.sender.?.rto;
            return;
        },
        else => {},
    }
    // Denied or failed resets still end the stream from our side.
    for (r.streams.items) |id| {
        a.sender.?.resetStream(id);
        a.emit(.{ .outgoing_reset = id });
    }
    r.streams.deinit(a.allocator);
    a.request = null;
    a.next_request_seq +%= 1;
    a.startPendingResets();
}

/// Resets outgoing `stream` once everything queued on it has been sent, which
/// is how a data channel is closed (RFC 8831 section 6.7).
pub fn resetStream(a: *Association, stream: u16) Allocator.Error!void {
    if (!a.isEstablished()) return;
    if (!a.reconfig) {
        a.emit(.{ .outgoing_reset = stream });
        return;
    }
    if (std.mem.indexOfScalar(u16, a.pending_resets.items, stream) != null) return;
    try a.pending_resets.append(a.allocator, stream);
    a.startPendingResets();
}

fn startPendingResets(a: *Association) void {
    if (a.request != null or a.pending_resets.items.len == 0 or !a.isEstablished()) return;
    const sender = &a.sender.?;

    var ready: usize = 0;
    for (a.pending_resets.items) |id| ready += @intFromBool(!sender.hasQueued(id));
    if (ready == 0) return;
    // Reserved up front, so a failure leaves every reset pending.
    var streams: std.ArrayList(u16) = std.ArrayList(u16).initCapacity(a.allocator, @min(ready, 64)) catch return;
    var i: usize = 0;
    while (i < a.pending_resets.items.len) {
        const id = a.pending_resets.items[i];
        if (sender.hasQueued(id) or streams.items.len == 64) {
            i += 1;
            continue;
        }
        streams.appendAssumeCapacity(id);
        _ = a.pending_resets.swapRemove(i);
    }
    a.request = .{ .seq = a.next_request_seq, .last_tsn = sender.next_tsn -% 1, .streams = streams };
}

fn sendShutdown(a: *Association) void {
    a.state = .shutdown_sent;
    a.startControlTimer();
}

fn startControlTimer(a: *Association) void {
    a.control_attempts = 0;
    a.control_rto = a.sender.?.rto;
    a.control_at = a.now;
    a.controlTimeout();
}

fn protocolError(a: *Association) void {
    a.fail(.protocol_error);
}

fn close(a: *Association, reason: CloseReason) void {
    if (a.state == .closed) return;
    a.state = .closed;
    a.close_reason = reason;
    a.control_at = null;
    a.sack_at = null;
    a.heartbeat_at = null;
    if (a.sender) |*sender| sender.t3_at = null;
    a.emit(.{ .closed = reason });
}

/// Begins a graceful shutdown: queued data is delivered first.
pub fn shutdown(a: *Association) void {
    switch (a.state) {
        .established => {
            a.state = .shutdown_pending;
            if (a.sender.?.idle()) a.sendShutdown();
        },
        .cookie_wait, .cookie_echoed => a.close(.shutdown),
        else => {},
    }
}

/// Sends ABORT and closes immediately, dropping anything unsent.
pub fn abort(a: *Association) void {
    a.fail(.aborted);
}

fn fail(a: *Association, reason: CloseReason) void {
    if (a.state == .closed) return;
    if (a.peer_tag != 0) {
        var buffer: [16]u8 = undefined;
        var w: chunk.Writer = .init(&buffer, a.header(a.peer_tag));
        _ = w.chunk(.abort, 0, 0);
        a.queueStandalone(w.finish()) catch {};
    }
    a.close(reason);
}

pub fn send(a: *Association, stream: u16, ppid: u32, data: []const u8, options: SendOptions) error{ WouldBlock, OutOfMemory, InvalidState, InvalidStream }!void {
    if (a.state != .established) return error.InvalidState;
    if (stream >= a.outbound_streams) return error.InvalidStream;
    try a.sender.?.enqueue(a.now, stream, ppid, data, options);
}

pub fn bufferedAmount(a: *const Association, stream: u16) usize {
    const sender = if (a.sender) |*sender| sender else return 0;
    return sender.bufferedAmount(stream);
}

/// What the send buffer holds against `Config.send_buffer`, in `outbound.cost` units.
pub fn sendCharged(a: *const Association) usize {
    const sender = if (a.sender) |*sender| sender else return 0;
    return sender.charged;
}

pub fn streamCharged(a: *const Association, stream: u16) usize {
    const sender = if (a.sender) |*sender| sender else return 0;
    return sender.streamCharged(stream);
}

pub fn setBufferedAmountLowThreshold(a: *Association, stream: u16, threshold: usize) Allocator.Error!void {
    const sender = if (a.sender) |*sender| sender else return;
    try sender.setLowThreshold(stream, threshold);
}

pub fn timeout(a: *const Association) ?u64 {
    var next: ?u64 = null;
    const consider = struct {
        fn f(current: *?u64, at: ?u64) void {
            const value = at orelse return;
            if (current.* == null or value < current.*.?) current.* = value;
        }
    }.f;
    if (a.state == .closed) return null;
    consider(&next, a.control_at);
    consider(&next, a.sack_at);
    consider(&next, a.heartbeat_at);
    if (a.request) |r| if (r.sent) consider(&next, r.retransmit_at);
    if (a.sender) |*sender| {
        consider(&next, sender.timeout());
        consider(&next, sender.nextExpiry());
    }
    return next;
}

pub fn handleTimeout(a: *Association, now: u64) void {
    a.now = now;
    if (a.state == .closed) return;

    if (a.control_at) |at| if (now >= at) a.controlTimeout();
    if (a.state == .closed) return;

    if (a.sack_at) |at| if (now >= at) {
        a.sack_at = null;
        a.sack_needed = true;
    };

    if (a.sender) |*sender| {
        sender.expire(now);
        if (sender.t3_at) |at| if (now >= at) {
            // A receiver that keeps acknowledging may hold its window shut
            // indefinitely, so lost window probes are not errors (RFC 9260 section 6.1).
            const probing = sender.probingZeroWindow() and a.sack_since_t3;
            a.sack_since_t3 = false;
            if (!probing) {
                a.error_count +|= 1;
                if (a.error_count > a.config.max_retransmits) {
                    a.fail(.timeout);
                    return;
                }
            }
            sender.onT3(now);
        };
    }

    if (a.heartbeat_at) |at| if (now >= at and a.isEstablished()) {
        if (a.heartbeat_sent != null) {
            a.error_count +|= 1;
            if (a.error_count > a.config.max_retransmits) {
                a.fail(.timeout);
                return;
            }
        }
        a.heartbeat_sent = now;
        a.heartbeat_due = true;
        a.heartbeat_nonce = a.random.int(u64);
        const rto = if (a.sender) |*sender| sender.rto else 0;
        a.heartbeat_at = now + @as(u64, a.config.heartbeat_interval_ms) * ms + rto;
    };

    if (a.request) |*r| if (r.sent and now >= r.retransmit_at) {
        r.sent = false;
    };
}

fn controlTimeout(a: *Association) void {
    const limit = if (a.state == .cookie_wait or a.state == .cookie_echoed) a.config.max_init_retransmits else a.config.max_retransmits;
    if (a.control_attempts > limit) {
        a.close(.timeout);
        return;
    }
    a.control_due = true;
    a.control_attempts += 1;
    a.control_at = a.now + a.control_rto;
    a.control_rto = @min(a.control_rto * 2, @as(u64, a.config.timing.rto_max_ms) * ms);
}

/// True when `pollPacket` would produce something now.
pub fn wantsToSend(a: *const Association) bool {
    if (a.standalone.items.len > 0 or a.heartbeat_acks.items.len > 0) return true;
    if (a.control_due or a.cookie_ack_due or a.shutdown_ack_due or a.sack_needed or a.responses_due_len > 0) return true;
    if (a.request) |r| if (!r.sent) return true;
    if (a.heartbeat_due) return true;
    if (a.state == .established or a.state == .shutdown_pending or a.state == .shutdown_received) {
        if (a.sender) |*sender| return sender.wantsToSend();
    }
    return false;
}

/// Writes the next packet into `buffer` (at most the MTU), or returns null
/// when there is nothing to send.
pub fn pollPacket(a: *Association, now: u64, buffer: []u8) ?[]u8 {
    a.now = now;
    const out = buffer[0..@min(buffer.len, a.mtu)];

    if (a.standalone.items.len > 0) {
        const packet = a.standalone.orderedRemove(0);
        defer a.allocator.free(packet);
        @memcpy(out[0..packet.len], packet);
        return out[0..packet.len];
    }
    if (a.heartbeat_acks.items.len > 0) {
        const packet = a.heartbeat_acks.orderedRemove(0);
        defer a.allocator.free(packet);
        @memcpy(out[0..packet.len], packet);
        return out[0..packet.len];
    }

    if (a.control_due) {
        a.control_due = false;
        switch (a.state) {
            .cookie_wait => {
                var w: chunk.Writer = .init(out, a.header(0));
                writeInit(&w, .init, a.config, a.local_tag, a.local_initial_tsn, null) catch return null;
                return w.finish();
            },
            .cookie_echoed => {
                var w: chunk.Writer = .init(out, a.header(a.peer_tag));
                const value = w.chunk(.cookie_echo, 0, a.cookie_echo.?.len) orelse return null;
                @memcpy(value, a.cookie_echo.?);
                return w.finish();
            },
            .shutdown_sent => {
                var w: chunk.Writer = .init(out, a.header(a.peer_tag));
                const value = w.chunk(.shutdown, 0, 4).?;
                std.mem.writeInt(u32, value[0..4], a.receiver.?.cumulative_tsn, .big);
                return w.finish();
            },
            .shutdown_ack_sent => a.shutdown_ack_due = true,
            else => {},
        }
    }
    if (a.local_tag == 0 or a.peer_tag == 0 or a.receiver == null) return null;

    var w: chunk.Writer = .init(out, a.header(a.peer_tag));
    if (a.cookie_ack_due) {
        _ = w.chunk(.cookie_ack, 0, 0);
        a.cookie_ack_due = false;
    }
    if (a.shutdown_ack_due) {
        _ = w.chunk(.shutdown_ack, 0, 0);
        a.shutdown_ack_due = false;
    }

    const sender = &a.sender.?;
    const sending_data = a.isEstablished() and sender.wantsToSend();
    if (a.sack_needed or (a.sack_at != null and sending_data)) {
        if (a.receiver.?.writeSack(&w)) {
            a.sack_needed = false;
            a.sack_at = null;
            a.data_packets = 0;
        }
    }

    if (a.isEstablished() or a.state == .shutdown_sent) {
        _ = sender.writeForwardTsn(&w);
        a.writeReconfig(&w);
        if (a.heartbeat_due) a.writeHeartbeat(&w, a.heartbeat_sent.?);
    }
    if (a.state == .established or a.state == .shutdown_pending or a.state == .shutdown_received) {
        _ = sender.write(now, &w);
    }
    if (w.isEmpty()) return null;
    // Packets that set up or tear down state above keep their CRC32c.
    if (a.zero_checksum and a.config.zero_checksum) return w.finishUnchecked();
    return w.finish();
}

fn writeHeartbeat(a: *Association, w: *chunk.Writer, sent: u64) void {
    const value = w.chunk(.heartbeat, 0, chunk.parameterLength(16)) orelse return;
    a.heartbeat_due = false;
    var info: [16]u8 = undefined;
    std.mem.writeInt(u64, info[0..8], sent, .little);
    std.mem.writeInt(u64, info[8..16], a.heartbeat_nonce, .little);
    _ = chunk.writeParameter(value, .heartbeat_info, &info);
}

fn writeReconfig(a: *Association, w: *chunk.Writer) void {
    var len: usize = 0;
    len += a.responses_due_len * chunk.parameterLength(8);
    const request = if (a.request) |*r| (if (!r.sent) r else null) else null;
    if (request) |r| len += chunk.parameterLength(12 + r.streams.items.len * 2);
    if (len == 0) return;

    const value = w.chunk(.reconfig, 0, len) orelse return;
    var at: usize = 0;
    for (a.responses_due[0..a.responses_due_len]) |response| {
        var param: [8]u8 = undefined;
        std.mem.writeInt(u32, param[0..4], response.seq, .big);
        std.mem.writeInt(u32, param[4..8], @backingInt(response.result), .big);
        at += chunk.writeParameter(value[at..], .reconfig_response, &param);
    }
    a.responses_due_len = 0;
    if (request) |r| {
        var param: [12 + 128]u8 = undefined;
        std.mem.writeInt(u32, param[0..4], r.seq, .big);
        std.mem.writeInt(u32, param[4..8], a.peer_request_seq -% 1, .big);
        std.mem.writeInt(u32, param[8..12], r.last_tsn, .big);
        for (r.streams.items, 0..) |id, i| std.mem.writeInt(u16, param[12 + i * 2 ..][0..2], id, .big);
        _ = chunk.writeParameter(value[at..], .outgoing_reset, param[0 .. 12 + r.streams.items.len * 2]);
        r.sent = true;
        r.retransmit_at = a.now + a.sender.?.rto;
    }
}
