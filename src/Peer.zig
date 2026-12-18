//! A WebRTC peer connection limited to data channels, driven Sans-I/O: feed
//! datagrams to `handleReceive`, call `handleTimeout` at `timeout()`, send
//! what `pollTransmit` returns, and drain `pollEvent`.
//!
//! - `create` heap-allocates; `destroy` frees at once without telling the
//!   remote (`close` first for that). Not thread-safe; `notify` only flags
//!   work and must not call back into the peer.
//! - `send` copies. Event data is borrowed until the next `pollEvent`,
//!   `handleReceive`, or `handleTimeout`. Undrained messages hold the SCTP
//!   receive window, and DCEP and resets act only as events are polled.
//! - `send` succeeding means queued: reliable messages are retransmitted
//!   until acknowledged or the association fails, others dropped only by
//!   their channel's policy. A full `sctp.send_buffer` gives
//!   `error.WouldBlock`; `buffered_amount_low` follows as it drains.
//! - `pauseReceive` stops `pollEvent` at the next message while ICE, DTLS,
//!   and SCTP carry on; held messages fill the window and throttle the
//!   remote. Events behind a held message wait with it. One window per
//!   association, so pausing is per peer.
//! - `close` sends queued data, then shuts SCTP and DTLS down; `abort` stops
//!   at once. A failure or `connect_timeout_ms` ends the peer: `getState`
//!   changes at once, and `pollEvent` delivers what was received, then
//!   `channel_closed` per open channel, then `closed`. A paused peer holds
//!   these until resumed.
//!
//! The remote is authenticated only by the DTLS fingerprint in its
//! description, which must reach us over an authenticated channel.

const Peer = @This();

const std = @import("std");
const net = @import("net.zig");
const ice = @import("ice.zig");
const sdp = @import("sdp.zig");
const dtls = @import("dtls.zig");
const stun = @import("stun.zig");
const turn = @import("turn.zig");
const channel = @import("channel.zig");
const Association = @import("sctp/Association.zig");
const Allocator = std.mem.Allocator;
const IpAddress = net.IpAddress;

const ms = std.time.ns_per_ms;

pub const Config = struct {
    certificate: *dtls.Certificate,
    candidate_policy: sdp.CandidatePolicy = .gathered,
    /// Seeds the peer's CSPRNG. Must come from a secure source in production,
    /// for example `std.Io.randomSecure`; tests may pass a fixed value.
    seed: [32]u8,
    ice: ice.Config = .{},
    sctp: Association.Config = .{},
    /// Largest UDP payload this peer sends, including any TURN framing.
    /// Clamped to [`min_mtu`, `net.max_datagram` - 4].
    mtu: u16 = 1200,
    /// Advertised in `a=max-message-size`. Capped at `sctp.receive_buffer`,
    /// since a larger message could never be reassembled.
    max_message_size: u32 = 256 * 1024,
    max_channels: u16 = 64,
    /// ICE, DTLS, and SCTP must all be up within this long of the remote
    /// description being applied.
    connect_timeout_ms: u32 = 30_000,
    /// How long `close` waits for the SCTP shutdown before giving up.
    close_timeout_ms: u32 = 3_000,
    /// DTLS role taken when answering an offer with `a=setup:actpass`.
    answer_role: dtls.Role = .client,
    dtls_cipher_preference: dtls.CipherPreference = .aes_gcm,
};

pub const min_mtu = 576;

pub const Channel = packed struct(u32) {
    index: u16,
    generation: u16,
};

pub const State = enum { new, connecting, connected, closing, closed, failed };

pub const CloseReason = enum { closed, ice_failed, dtls_failed, sctp_failed, timeout };

pub const Message = struct {
    channel: Channel,
    binary: bool,
    /// Borrowed until the next `pollEvent`.
    data: []const u8,
};

pub const Event = union(enum) {
    /// A local candidate to signal to the remote (trickle ICE).
    candidate: ice.Candidate,
    gathering_complete,
    ice_state: ice.State,
    /// DTLS and SCTP are up; channels can carry data.
    connected,
    channel_open: Channel,
    channel_closed: Channel,
    message: Message,
    buffered_amount_low: Channel,
    /// Emitted once. The peer sends nothing further except what is already queued.
    closed: CloseReason,
};

pub const Notify = struct {
    context: *anyopaque,
    call: *const fn (context: *anyopaque, peer: *Peer) void,
};

pub const SendError = error{ InvalidState, MessageTooLarge, WouldBlock, OutOfMemory };

pub const ChannelInfo = struct {
    label: []const u8,
    protocol: []const u8,
    ordered: bool,
    max_retransmits: ?u16,
    max_lifetime_ms: ?u16,
    stream: ?u16,
    state: channel.State,
};

pub const Stats = struct {
    state: State,
    ice_state: ice.State,
    selected_remote: ?IpAddress,
    datagrams_sent: u64,
    datagrams_received: u64,
    bytes_sent: u64,
    bytes_received: u64,
    smoothed_rtt_ns: ?u64,
    congestion_window: usize,
    /// Negotiated DTLS cipher suite, empty before the handshake completes.
    cipher_suite: []const u8,
    bytes_in_flight: usize,
    /// Bytes accepted by `send` that the remote has not acknowledged.
    bytes_unacknowledged: usize,
    /// SCTP message interleaving (RFC 8260) was negotiated.
    interleaving: bool,
};

const Early = struct {
    socket: net.Socket,
    relay: ?*turn.Client,
    from: IpAddress,
    len: u16,
    bytes: [net.max_datagram]u8,
};

const Slot = struct {
    generation: u16 = 0,
    used: bool = false,
    stream: ?u16 = null,
    label: []u8 = &.{},
    protocol: []u8 = &.{},
    ordered: bool = true,
    max_retransmits: ?u16 = null,
    max_lifetime_ms: ?u16 = null,
    priority: u16 = 256,
    negotiated: bool = false,
    state: channel.State = .connecting,
    /// Until the remote acknowledges an in-band open, messages go ordered (RFC 8832 section 6).
    acknowledged: bool = false,
    reset_out: bool = false,
    reset_in: bool = false,
};

allocator: Allocator,
config: Config,
csprng: std.Random.DefaultCsprng,

agent: ice.Agent,
session: dtls.Session = undefined,
has_session: bool = false,
association: Association = undefined,
has_association: bool = false,
outbox: net.Outbox = .init(64),

state: State = .new,
local_kind: ?enum { offer, answer } = null,
remote_text: ?[]u8 = null,
remote: sdp.Remote = undefined,
has_remote: bool = false,
dtls_role: ?dtls.Role = null,
session_id: u64,
session_version: u64 = 1,

channels: std.ArrayList(Slot) = .empty,
streams: std.array_hash_map.Auto(u16, u16) = .empty,
events: std.ArrayList(Event) = .empty,
event_head: usize = 0,

early: ?*Early = null,
/// Set when the peer ends; reported by `pollEvent` after everything else.
close_reason: ?CloseReason = null,
close_reported: bool = false,
close_cursor: usize = 0,
receive_paused: bool = false,
connect_deadline: ?u64 = null,
close_deadline: ?u64 = null,
plain: [net.max_datagram]u8 = undefined,

/// Called once when the peer goes from idle to having work for its driver,
/// so an event loop can track dirty peers without scanning all of them.
notify: ?Notify = null,
dirty: bool = false,
/// Free for the driver, for example an index into its own tables.
user: usize = 0,

datagrams_sent: u64 = 0,
datagrams_received: u64 = 0,
last_authenticated_data: u64 = 0,
bytes_sent: u64 = 0,
bytes_received: u64 = 0,

pub fn create(allocator: Allocator, config: Config) Allocator.Error!*Peer {
    var checked = config;
    checked.mtu = std.math.clamp(config.mtu, min_mtu, net.max_datagram - 4);
    checked.max_message_size = @min(config.max_message_size, config.sctp.receive_buffer);
    const p = try allocator.create(Peer);
    p.* = .{
        .allocator = allocator,
        .config = checked,
        .csprng = .init(config.seed),
        .agent = undefined,
        .session_id = 0,
    };
    p.agent = .init(allocator, p.random(), config.ice, .controlling);
    p.session_id = p.random().int(u63);
    return p;
}

pub fn destroy(p: *Peer) void {
    if (p.has_association) p.association.deinit();
    if (p.has_session) p.session.deinit();
    p.agent.deinit();
    p.outbox.deinit(p.allocator);
    if (p.remote_text) |text| p.allocator.free(text);
    if (p.early) |early| p.allocator.destroy(early);
    for (p.channels.items) |*slot| p.freeSlot(slot);
    p.channels.deinit(p.allocator);
    p.streams.deinit(p.allocator);
    p.events.deinit(p.allocator);
    const allocator = p.allocator;
    allocator.destroy(p);
}

fn random(p: *Peer) std.Random {
    return p.csprng.random();
}

fn emit(p: *Peer, event: Event) void {
    p.events.append(p.allocator, event) catch return p.fail(if (p.has_association) .sctp_failed else .ice_failed);
    p.markDirty();
}

/// Holds back incoming messages; see the file documentation.
pub fn pauseReceive(p: *Peer) void {
    p.receive_paused = true;
}

pub fn resumeReceive(p: *Peer) void {
    if (!p.receive_paused) return;
    p.receive_paused = false;
    p.markDirty();
}

pub fn isReceivePaused(p: *const Peer) bool {
    return p.receive_paused;
}

/// Whether SCTP holds events that `pollEvent` has not returned, such as a
/// message held back by a pause or a `pollEventWithin` limit.
pub fn holdsEvents(p: *const Peer) bool {
    return p.has_association and p.association.hasEvents();
}

/// Records that the driver must poll this peer again.
pub fn markDirty(p: *Peer) void {
    if (p.dirty) return;
    p.dirty = true;
    if (p.notify) |n| n.call(n.context, p);
}

/// Clears the flag behind `notify`; the driver calls this before flushing.
pub fn clearDirty(p: *Peer) void {
    p.dirty = false;
}

pub fn getState(p: *const Peer) State {
    return p.state;
}

pub fn iceState(p: *const Peer) ice.State {
    return p.agent.state;
}

pub fn addHostCandidate(p: *Peer, socket: net.Socket, address: IpAddress) Allocator.Error!void {
    try p.agent.addHost(socket, address);
}

/// Advertises the public address of a host socket, learned once for a socket
/// shared by many peers instead of by each peer asking a STUN server.
pub fn addReflexiveCandidate(p: *Peer, socket: net.Socket, mapped: IpAddress) Allocator.Error!void {
    try p.agent.addServerReflexive(socket, mapped);
}

/// Writes an offer and starts gathering. Call `writeLocalDescription` later
/// for a version that includes candidates gathered since.
pub fn createOffer(p: *Peer, now: u64, w: *std.Io.Writer) !void {
    if (p.local_kind == .answer or (p.has_remote and p.local_kind == null)) return error.InvalidState;
    if (p.local_kind == .offer) p.session_version += 1;
    p.local_kind = .offer;
    p.markDirty();
    p.agent.setRole(.controlling);
    try p.agent.gather(now);
    p.advance(now);
    try p.writeLocalDescription(w);
}

/// Writes an answer to the remote offer and starts gathering.
pub fn createAnswer(p: *Peer, now: u64, w: *std.Io.Writer) !void {
    if (!p.has_remote or p.local_kind == .offer) return error.InvalidState;
    if (p.local_kind == .answer) p.session_version += 1;
    p.local_kind = .answer;
    p.markDirty();
    try p.agent.gather(now);
    p.advance(now);
    try p.writeLocalDescription(w);
}

pub fn writeLocalDescription(p: *Peer, w: *std.Io.Writer) !void {
    const kind = p.local_kind orelse return error.InvalidState;
    const setup: sdp.Setup = if (kind == .offer) .actpass else switch (p.dtls_role.?) {
        .client => .active,
        .server => .passive,
    };
    const local: sdp.Local = .{
        .session_id = p.session_id,
        .candidate_policy = p.config.candidate_policy,
        .session_version = p.session_version,
        .ice_ufrag = p.agent.localUfrag(),
        .ice_pwd = p.agent.localPwd(),
        .ice_lite = p.config.ice.lite,
        .fingerprint = p.config.certificate.fingerprint,
        .setup = setup,
        .mid = if (kind == .answer) p.remote.mid else "0",
        .sctp_port = p.config.sctp.port,
        .max_message_size = p.config.max_message_size,
        .candidates = p.agent.localCandidates(),
        .end_of_candidates = p.agent.gatheringComplete(),
        .rejected = if (kind == .answer) p.remote.rejected[0..p.remote.rejected_count] else &.{},
        .section_index = if (kind == .answer) p.remote.section_index else 0,
    };
    try sdp.write(&local, w);
}

pub const DescriptionKind = enum { offer, answer };

pub const DescriptionError = error{ InvalidState, InvalidSdp, InvalidCredentials, IncompatibleIceLite } ||
    dtls.Error || Allocator.Error;

pub fn setRemoteDescription(p: *Peer, now: u64, kind: DescriptionKind, text: []const u8) DescriptionError!void {
    if (p.state == .closed or p.state == .failed) return error.InvalidState;
    switch (kind) {
        .offer => if (p.local_kind == .offer) return error.InvalidState,
        .answer => if (p.local_kind != .offer) return error.InvalidState,
    }

    const copy = try p.allocator.dupe(u8, text);
    errdefer p.allocator.free(copy);
    const remote = try sdp.parse(copy);
    if (remote.ice_lite and p.config.ice.lite) return error.IncompatibleIceLite;

    const role: dtls.Role = switch (kind) {
        .offer => switch (remote.setup) {
            .actpass => p.config.answer_role,
            .active => .server,
            .passive => .client,
        },
        .answer => switch (remote.setup) {
            .active => .server,
            .passive => .client,
            .actpass => return error.InvalidSdp,
        },
    };
    if (p.dtls_role) |existing| {
        // Renegotiation may restart ICE but cannot swap the DTLS roles of a live session.
        if (existing != role) return error.InvalidState;
    }

    // A new remote ufrag in an offer is an ICE restart, which the answer joins
    // with fresh credentials of its own (RFC 8839 section 4.4.1.1.1).
    if (kind == .offer and p.has_remote and !std.mem.eql(u8, p.remote.ice_ufrag, remote.ice_ufrag)) p.agent.restart();
    try p.agent.setRemoteCredentials(remote.ice_ufrag, remote.ice_pwd);
    if (kind == .offer) p.agent.setRole(if (remote.ice_lite) .controlling else .controlled);
    if (remote.ice_lite) p.agent.setRole(.controlling);

    for (remote.remoteCandidates()) |c| p.agent.addRemoteCandidate(c) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        // Candidates past the limit are ignored; the ones already taken suffice.
        error.TooManyCandidates => break,
    };
    if (remote.end_of_candidates) p.agent.endOfRemoteCandidates();

    if (!p.has_session) {
        try p.session.init(p.allocator, p.config.certificate, role, p.random(), p.dtlsMtu());
        p.has_session = true;
        p.session.preferCiphers(p.config.dtls_cipher_preference);
        p.dtls_role = role;
        p.config.sctp.remote_port = remote.sctp_port;
        p.assignStreams();
    }
    p.session.expectFingerprints(remote.remoteFingerprints());

    // Nothing below fails, so the text changes owner exactly once.
    if (p.remote_text) |old| p.allocator.free(old);
    p.remote_text = copy;
    p.remote = remote;
    p.has_remote = true;

    if (p.state == .new) {
        p.state = .connecting;
        p.connect_deadline = now + @as(u64, p.config.connect_timeout_ms) * ms;
    }
    p.markDirty();
    p.advance(now);
}

fn dtlsMtu(p: *const Peer) u16 {
    // Leave room for Send indication framing when a TURN relay may carry the traffic.
    const turn_overhead: u16 = if (p.config.ice.turn_servers.len > 0) 56 else 0;
    return p.config.mtu - turn_overhead;
}

/// Apply the remote SDP before trickling. Ignore candidates tagged for
/// another ICE generation. Untagged lines must be ordered by signaling.
pub fn addRemoteCandidate(p: *Peer, line: []const u8) !void {
    const trickle = try sdp.parseTrickle(line);
    if (trickle.ufrag) |ufrag| {
        if (!p.has_remote) return error.InvalidState;
        if (!std.mem.eql(u8, p.remote.ice_ufrag, ufrag)) return;
    }
    try p.agent.addRemoteCandidate(trickle.candidate);
    p.markDirty();
}

pub fn endOfRemoteCandidates(p: *Peer) void {
    p.agent.endOfRemoteCandidates();
}

/// Starts an ICE restart; follow with `createOffer`. Only the offerer can
/// restart, since only it can send a new offer.
pub fn restartIce(p: *Peer) error{InvalidState}!void {
    if (p.local_kind != .offer or p.state == .closed or p.state == .failed) return error.InvalidState;
    p.agent.restart();
    p.markDirty();
}

pub fn remoteMaxMessageSize(p: *const Peer) ?u64 {
    if (!p.has_remote) return null;
    return p.remote.max_message_size;
}

pub fn handleReceive(p: *Peer, now: u64, socket: net.Socket, from: IpAddress, data: []const u8) void {
    if (p.state == .closed or p.state == .failed or data.len == 0 or data.len > net.max_datagram) return;
    p.datagrams_received += 1;
    p.bytes_received += data.len;

    if (p.agent.relayFor(socket, from)) |relay| {
        if (relay.unwrap(data)) |inner| {
            p.dispatch(now, socket, relay, inner.peer, inner.data);
        } else if (stun.parse(data)) |m| {
            p.agent.handleStun(now, socket, null, from, &m, &p.outbox) catch {};
        } else |_| {}
    } else {
        p.dispatch(now, socket, null, from, data);
    }
    p.advance(now);
}

/// Demultiplexes by first byte (RFC 7983).
fn dispatch(p: *Peer, now: u64, socket: net.Socket, relay: ?*turn.Client, from: IpAddress, data: []const u8) void {
    // TURN framing can wrap an empty payload.
    if (data.len == 0) return;
    switch (data[0]) {
        0...3 => {
            const m = stun.parse(data) catch return;
            p.agent.handleStun(now, socket, relay, from, &m, &p.outbox) catch {};
        },
        20...63 => {
            // An authenticated check and ClientHello can outrun the SDP answer.
            if ((!p.has_session or !p.session.started) and !dtls.Session.isClientHello(data)) return;
            if (!p.has_session or !p.agent.isVerified(socket, relay, from)) return p.holdEarly(socket, relay, from, data);
            p.session.feed(now, data) catch return p.fail(.dtls_failed);
            while (true) {
                const record = p.session.read(&p.plain) catch return p.fail(.dtls_failed);
                const packet = record orelse break;
                p.last_authenticated_data = now;
                if (p.has_association) p.association.handlePacket(now, packet) catch return p.fail(.sctp_failed);
            }
        },
        else => {},
    }
}

/// Holds the first DTLS datagram from a known pair that arrives before the
/// local check to it succeeds. Nothing is sent until the path is verified;
/// holding it only saves the remote a handshake retransmission.
fn holdEarly(p: *Peer, socket: net.Socket, relay: ?*turn.Client, from: IpAddress, data: []const u8) void {
    if (p.early != null or !p.agent.hasPair(socket, relay, from)) return;
    const early = p.allocator.create(Early) catch return;
    early.* = .{ .socket = socket, .relay = relay, .from = from, .len = @intCast(data.len), .bytes = undefined };
    @memcpy(early.bytes[0..data.len], data);
    p.early = early;
}

fn replayEarly(p: *Peer, now: u64) void {
    const early = p.early orelse return;
    if (!p.agent.isVerified(early.socket, early.relay, early.from)) return;
    p.early = null;
    defer p.allocator.destroy(early);
    p.dispatch(now, early.socket, early.relay, early.from, early.bytes[0..early.len]);
}

/// Ends the peer as soon as SCTP closes, even while a paused receive holds
/// the association's own `closed` event back.
fn checkAssociation(p: *Peer) void {
    if (!p.has_association) return;
    const reason = p.association.close_reason orelse return;
    if (reason == .shutdown) {
        p.finish(.closed);
    } else {
        p.fail(.sctp_failed);
    }
}

fn advance(p: *Peer, now: u64) void {
    p.checkAssociation();
    while (p.agent.pollEvent()) |event| switch (event) {
        .candidate => |c| p.emit(.{ .candidate = c }),
        .gathering_complete => p.emit(.gathering_complete),
        .state => |s| {
            p.emit(.{ .ice_state = s });
            if (s == .failed and p.state != .closed) p.fail(.ice_failed);
        },
    };
    if (p.state == .closed or p.state == .failed or !p.has_session) return;
    p.replayEarly(now);

    if (p.agent.selectedPath()) |path| {
        // ChannelData framing costs 4 bytes instead of a 36-byte Send indication.
        if (path.relay) |relay| relay.bindChannel(now, path.remote, &p.outbox) catch {};
    }
    if (!p.session.started and p.dtls_role == .client and p.agent.selectedPath() != null) {
        p.session.start(now) catch return p.fail(.dtls_failed);
    }
    switch (p.session.state) {
        .failed => return p.fail(.dtls_failed),
        .closed => return p.finish(.closed),
        .handshaking => {},
        .connected => if (!p.has_association) {
            const mtu = @min(p.session.maxPayload(), net.max_datagram);
            p.association.init(p.allocator, p.random(), p.config.sctp, mtu);
            p.has_association = true;
            p.association.connect(now);
        },
    }
}

pub fn timeout(p: *const Peer) ?u64 {
    if (p.state == .closed or p.state == .failed) return null;
    var next: ?u64 = null;
    const candidates = [_]?u64{
        p.agent.timeout(),
        if (p.has_session) p.session.timeout() else null,
        if (p.has_association) p.association.timeout() else null,
        if (p.state != .connected) p.connect_deadline else null,
        p.close_deadline,
    };
    for (candidates) |c| {
        const at = c orelse continue;
        if (next == null or at < next.?) next = at;
    }
    return next;
}

pub fn handleTimeout(p: *Peer, now: u64) void {
    if (p.state == .closed or p.state == .failed) return;
    if (p.close_deadline) |at| if (now >= at) return p.fail(.timeout);
    if (p.state != .connected) if (p.connect_deadline) |at| if (now >= at) return p.fail(.timeout);

    p.agent.handleTimeout(now, &p.outbox) catch {};
    if (p.has_session) p.session.handleTimeout(now) catch return p.fail(.dtls_failed);
    if (p.has_association) p.association.handleTimeout(now);
    p.advance(now);
}

/// Writes the next datagram into `buffer` (at least `net.max_datagram`
/// bytes) and returns where to send it, or null when there is nothing to send.
pub fn pollTransmit(p: *Peer, now: u64, buffer: []u8) ?net.Transmit {
    if (p.outbox.pop(buffer)) |t| return p.count(t);
    if (!p.has_session) return null;
    const path = p.agent.selectedPath() orelse return null;
    const headroom = if (path.relay) |relay| relay.headroom(path.remote) else 0;

    var record: [net.max_datagram]u8 = undefined;
    if (p.session.queue.pop(&record)) |queued| {
        @memcpy(buffer[headroom..][0..queued.data.len], queued.data);
        return p.count(frame(path, buffer, queued.data.len));
    }

    if (!p.has_association or p.session.state != .connected) return null;
    if (!p.association.wantsToSend()) return null;
    const packet = p.association.pollPacket(now, &p.plain) orelse return null;
    const out = buffer[headroom .. buffer.len - 4];
    const len = p.session.write(packet, out) catch {
        p.fail(.dtls_failed);
        return null;
    };
    return p.count(frame(path, buffer, len));
}

/// Adds TURN framing in front of a payload written after the relay's headroom.
fn frame(path: ice.Path, buffer: []u8, len: usize) net.Transmit {
    if (path.relay) |relay| {
        const total = relay.wrap(buffer, len, path.remote);
        return .{ .socket = path.socket, .to = relay.server.address, .data = buffer[0..total] };
    }
    return .{ .socket = path.socket, .to = path.remote, .data = buffer[0..len] };
}

fn count(p: *Peer, t: net.Transmit) net.Transmit {
    p.datagrams_sent += 1;
    p.bytes_sent += t.data.len;
    return t;
}

pub fn pollEvent(p: *Peer) ?Event {
    return p.pollEventWithin(std.math.maxInt(usize));
}

/// Like `pollEvent`, but leaves a message larger than `limit` bytes queued.
pub fn pollEventWithin(p: *Peer, limit: usize) ?Event {
    const message_limit = if (p.receive_paused) 0 else limit;
    while (true) {
        if (p.event_head < p.events.items.len) {
            const event = p.events.items[p.event_head];
            p.event_head += 1;
            return event;
        }
        p.events.clearRetainingCapacity();
        p.event_head = 0;
        if (!p.has_association) return p.pollClose();

        // An over-limit record can never fit the application queue. Consume it
        // here so handleMessage can reject it instead of holding it forever.
        const event = p.association.pollEvent(message_limit) orelse blocked: {
            if (!p.receive_paused and (p.association.peekMessageSize() orelse 0) > p.config.max_message_size)
                break :blocked p.association.pollEvent(std.math.maxInt(usize)).?;
            // Draining messages can reopen the receive window, which the remote should hear about.
            if (p.association.wantsToSend()) p.markDirty();
            if (p.association.hasEvents()) return null;
            return p.pollClose();
        };
        switch (event) {
            .established => {
                if (p.close_reason != null) continue;
                p.state = .connected;
                p.connect_deadline = null;
                p.openChannels();
                p.emit(.connected);
            },
            .message => |m| if (p.handleMessage(m.stream, m.ppid, m.data)) |message| return .{ .message = message },
            .incoming_reset => |stream| p.handleIncomingReset(stream),
            .outgoing_reset => |stream| p.handleOutgoingReset(stream),
            .buffered_amount_low => |stream| if (p.streams.get(stream)) |index| {
                p.emit(.{ .buffered_amount_low = p.handleOf(index) });
            },
            .closed => p.checkAssociation(),
        }
    }
}

/// Once the peer has ended and everything before it is delivered, reports
/// each open channel as closed and then the peer itself.
fn pollClose(p: *Peer) ?Event {
    const reason = p.close_reason orelse return null;
    if (p.close_reported) return null;
    while (p.close_cursor < p.channels.items.len) {
        const i = p.close_cursor;
        p.close_cursor += 1;
        const slot = &p.channels.items[i];
        if (!slot.used or (slot.state != .open and slot.state != .closing)) continue;
        slot.state = .closed;
        return .{ .channel_closed = p.handleOf(@intCast(i)) };
    }
    p.close_reported = true;
    return .{ .closed = reason };
}

fn handleOf(p: *const Peer, index: u16) Channel {
    return .{ .index = index, .generation = p.channels.items[index].generation };
}

fn slotOf(p: *Peer, ch: Channel) ?*Slot {
    if (ch.index >= p.channels.items.len) return null;
    const slot = &p.channels.items[ch.index];
    if (!slot.used or slot.generation != ch.generation) return null;
    return slot;
}

pub fn createChannel(p: *Peer, options: channel.Options) error{ InvalidState, TooManyChannels, StreamInUse, InvalidLabel, OutOfMemory }!Channel {
    if (p.state == .closing or p.state == .closed or p.state == .failed) return error.InvalidState;
    if (options.label.len > channel.max_label or options.protocol.len > channel.max_label) return error.InvalidLabel;
    if (options.id) |id| {
        if (p.streams.contains(id) or id >= p.config.sctp.max_streams) return error.StreamInUse;
    }

    const index = p.freeSlotIndex() orelse return error.TooManyChannels;
    // `assignStreams` may later map every channel at once.
    try p.streams.ensureTotalCapacity(p.allocator, p.channels.items.len + 1);
    const label = try p.allocator.dupe(u8, options.label);
    errdefer p.allocator.free(label);
    const protocol = try p.allocator.dupe(u8, options.protocol);
    errdefer p.allocator.free(protocol);
    if (index == p.channels.items.len) try p.channels.append(p.allocator, .{});

    const slot = &p.channels.items[index];
    slot.* = .{
        .generation = slot.generation,
        .used = true,
        .label = label,
        .protocol = protocol,
        .ordered = options.ordered,
        .max_retransmits = options.max_retransmits,
        .max_lifetime_ms = options.max_lifetime_ms,
        .priority = options.priority,
        .negotiated = options.id != null,
        .acknowledged = options.id != null,
    };
    if (options.id) |id| {
        slot.stream = id;
        p.streams.putAssumeCapacity(id, index);
    } else if (p.dtls_role != null) {
        p.assignStream(index);
    }
    if (p.state == .connected) p.openChannels();
    p.markDirty();
    return p.handleOf(index);
}

fn freeSlotIndex(p: *const Peer) ?u16 {
    for (p.channels.items, 0..) |slot, i| {
        if (!slot.used) return @intCast(i);
    }
    if (p.channels.items.len >= p.config.max_channels) return null;
    return @intCast(p.channels.items.len);
}

fn freeSlot(p: *Peer, slot: *Slot) void {
    if (!slot.used) return;
    p.allocator.free(slot.label);
    p.allocator.free(slot.protocol);
    if (slot.stream) |stream| _ = p.streams.swapRemove(stream);
    slot.* = .{ .generation = slot.generation +% 1 };
}

fn assignStreams(p: *Peer) void {
    for (p.channels.items, 0..) |slot, i| {
        if (slot.used and slot.stream == null) p.assignStream(@intCast(i));
    }
}

/// The DTLS client takes even stream ids and the server odd ones (RFC 8832 section 6).
fn assignStream(p: *Peer, index: u16) void {
    const parity: u16 = if (p.dtls_role.? == .client) 0 else 1;
    const limit = if (p.has_association and p.association.outbound_streams > 0) p.association.outbound_streams else p.config.sctp.max_streams;
    var id = parity;
    while (id < limit) : (id += 2) {
        if (p.streams.contains(id)) continue;
        p.streams.putAssumeCapacity(id, index);
        p.channels.items[index].stream = id;
        return;
    }
}

fn openChannels(p: *Peer) void {
    for (p.channels.items, 0..) |*slot, i| {
        if (!slot.used or slot.state != .connecting) continue;
        const stream = slot.stream orelse continue;
        if (stream >= p.association.outbound_streams) {
            p.closeSlot(@intCast(i));
            continue;
        }
        if (!slot.negotiated) {
            var buffer: [12 + 2 * channel.max_label]u8 = undefined;
            const options: channel.Options = .{
                .label = slot.label,
                .protocol = slot.protocol,
                .ordered = slot.ordered,
                .max_retransmits = slot.max_retransmits,
                .max_lifetime_ms = slot.max_lifetime_ms,
                .priority = slot.priority,
            };
            const open = channel.encodeOpen(&options, &buffer) catch unreachable;
            // DCEP messages are always ordered and reliable (RFC 8832 section 6),
            // and never refused for a full send buffer.
            p.association.send(stream, channel.ppid.dcep, open, .{ .admitted = true }) catch {
                p.closeSlot(@intCast(i));
                continue;
            };
        }
        // Like browsers, the opener may send as soon as the OPEN is queued.
        slot.state = .open;
        p.emit(.{ .channel_open = p.handleOf(@intCast(i)) });
    }
}

fn handleMessage(p: *Peer, stream: u16, ppid: u32, data: []const u8) ?Message {
    if (ppid == channel.ppid.dcep) {
        p.handleDcep(stream, data);
        return null;
    }
    // Larger than our a=max-message-size allows (RFC 8841 section 6).
    if (data.len > p.config.max_message_size) {
        p.fail(.sctp_failed);
        return null;
    }
    const index = p.streams.get(stream) orelse return null;
    const slot = &p.channels.items[index];
    if (slot.state != .open and slot.state != .closing) return null;
    slot.acknowledged = true;
    return switch (ppid) {
        channel.ppid.binary => .{ .channel = p.handleOf(index), .binary = true, .data = data },
        channel.ppid.string => .{ .channel = p.handleOf(index), .binary = false, .data = data },
        channel.ppid.binary_empty => .{ .channel = p.handleOf(index), .binary = true, .data = &.{} },
        channel.ppid.string_empty => .{ .channel = p.handleOf(index), .binary = false, .data = &.{} },
        else => null,
    };
}

fn handleDcep(p: *Peer, stream: u16, data: []const u8) void {
    if (channel.isAck(data)) {
        const index = p.streams.get(stream) orelse return;
        p.channels.items[index].acknowledged = true;
        return;
    }
    // A stream in use carries one of our channels, which a stray OPEN must not close.
    if (p.streams.contains(stream)) return;
    // The remote must use its own parity (RFC 8832 section 6); a stream we
    // cannot send on can be neither acknowledged nor reset.
    const remote_parity: u16 = if (p.dtls_role.? == .client) 1 else 0;
    if (stream % 2 != remote_parity or stream >= p.association.outbound_streams) return;
    // The remote treats its channel as open once the OPEN is queued, so a
    // refusal resets the stream rather than leaving it silently unread.
    const open = channel.parseOpen(data) catch return p.refuseChannel(stream);
    const index = p.freeSlotIndex() orelse return p.refuseChannel(stream);
    p.streams.ensureTotalCapacity(p.allocator, p.channels.items.len + 1) catch return p.refuseChannel(stream);
    const label = p.allocator.dupe(u8, open.label) catch return p.refuseChannel(stream);
    const protocol = p.allocator.dupe(u8, open.protocol) catch {
        p.allocator.free(label);
        return p.refuseChannel(stream);
    };
    if (index == p.channels.items.len) p.channels.append(p.allocator, .{}) catch {
        p.allocator.free(label);
        p.allocator.free(protocol);
        return p.refuseChannel(stream);
    };
    const slot = &p.channels.items[index];
    slot.* = .{
        .generation = slot.generation,
        .used = true,
        .stream = stream,
        .label = label,
        .protocol = protocol,
        .ordered = open.ordered,
        .max_retransmits = open.max_retransmits,
        .max_lifetime_ms = open.max_lifetime_ms,
        .priority = open.priority,
        .state = .open,
        .acknowledged = true,
    };
    p.streams.putAssumeCapacity(stream, index);
    p.association.send(stream, channel.ppid.dcep, &channel.ack, .{ .admitted = true }) catch {};
    p.emit(.{ .channel_open = p.handleOf(index) });
}

fn refuseChannel(p: *Peer, stream: u16) void {
    p.association.resetStream(stream) catch {};
}

fn handleIncomingReset(p: *Peer, stream: u16) void {
    const index = p.streams.get(stream) orelse return;
    const slot = &p.channels.items[index];
    slot.reset_in = true;
    if (!slot.reset_out and slot.state != .closing) {
        slot.state = .closing;
        p.association.resetStream(stream) catch {};
    }
    p.checkClosed(index);
}

fn handleOutgoingReset(p: *Peer, stream: u16) void {
    const index = p.streams.get(stream) orelse return;
    const slot = &p.channels.items[index];
    slot.reset_out = true;
    // Without RE-CONFIG support the remote can never reset back.
    if (!p.association.reconfig) slot.reset_in = true;
    p.checkClosed(index);
}

fn checkClosed(p: *Peer, index: u16) void {
    const slot = &p.channels.items[index];
    if (!slot.reset_in or !slot.reset_out) return;
    p.closeSlot(index);
}

fn closeSlot(p: *Peer, index: u16) void {
    const slot = &p.channels.items[index];
    const handle = p.handleOf(index);
    const was_open = slot.state == .open or slot.state == .closing;
    p.freeSlot(slot);
    if (was_open) p.emit(.{ .channel_closed = handle });
}

pub fn send(p: *Peer, ch: Channel, data: []const u8, binary: bool) SendError!void {
    return p.sendWith(ch, data, binary, false);
}

/// Like `send`, but skips the send-buffer check, for a caller that admitted
/// the message against its own conservative view of the buffer.
pub fn sendAdmitted(p: *Peer, ch: Channel, data: []const u8, binary: bool) error{ InvalidState, MessageTooLarge, OutOfMemory }!void {
    return p.sendWith(ch, data, binary, true) catch |err| switch (err) {
        error.WouldBlock => unreachable,
        else => |e| e,
    };
}

/// The largest message one channel can ever have accepted by `send`.
pub fn largestSendable(p: *const Peer) usize {
    return Association.largestAdmissible(p.config.sctp.send_buffer) -| Association.sendCost(0);
}

fn sendWith(p: *Peer, ch: Channel, data: []const u8, binary: bool, admitted: bool) SendError!void {
    const slot = p.slotOf(ch) orelse return error.InvalidState;
    if (slot.state != .open or p.state != .connected) return error.InvalidState;
    const limit = p.remote.max_message_size;
    if (limit != 0 and data.len > limit) return error.MessageTooLarge;
    if (!admitted and @max(data.len, 1) > p.largestSendable()) return error.MessageTooLarge;

    // SCTP cannot carry empty messages, so they travel as one zero byte (RFC 8831 section 6.6).
    const ppid = if (binary)
        (if (data.len == 0) channel.ppid.binary_empty else channel.ppid.binary)
    else
        (if (data.len == 0) channel.ppid.string_empty else channel.ppid.string);
    const payload: []const u8 = if (data.len == 0) &.{0} else data;

    p.association.send(slot.stream.?, ppid, payload, .{
        .unordered = !slot.ordered and slot.acknowledged,
        .max_retransmits = slot.max_retransmits,
        .lifetime_ms = if (slot.max_lifetime_ms) |l| l else null,
        .admitted = admitted,
    }) catch |err| return switch (err) {
        error.WouldBlock => {
            p.markDirty();
            return error.WouldBlock;
        },
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidState, error.InvalidStream => error.InvalidState,
    };
    p.markDirty();
}

/// Closes a channel: queued messages are sent, then its stream is reset.
/// `channel_closed` follows once the remote has reset its side too.
pub fn closeChannel(p: *Peer, ch: Channel) void {
    const slot = p.slotOf(ch) orelse return;
    switch (slot.state) {
        .closing, .closed => return,
        .connecting => {
            if (!p.has_association or !p.association.isEstablished()) return p.closeSlot(ch.index);
        },
        .open => {},
    }
    slot.state = .closing;
    const stream = slot.stream orelse return p.closeSlot(ch.index);
    p.association.resetStream(stream) catch {};
    p.markDirty();
}

pub fn channelInfo(p: *Peer, ch: Channel) ?ChannelInfo {
    const slot = p.slotOf(ch) orelse return null;
    return .{
        .label = slot.label,
        .protocol = slot.protocol,
        .ordered = slot.ordered,
        .max_retransmits = slot.max_retransmits,
        .max_lifetime_ms = slot.max_lifetime_ms,
        .stream = slot.stream,
        .state = slot.state,
    };
}

/// Bytes accepted by `send` on this channel but not yet transmitted.
pub fn bufferedAmount(p: *Peer, ch: Channel) usize {
    const slot = p.slotOf(ch) orelse return 0;
    if (!p.has_association) return 0;
    return p.association.bufferedAmount(slot.stream orelse return 0);
}

pub const SendCharge = struct {
    /// Against `sctp.send_buffer`, in `Association.sendCost` units.
    charged: usize = 0,
    /// Payload bytes not yet transmitted.
    unsent: usize = 0,
};

/// The whole send buffer's charge; `unsent` is left zero.
pub fn sendCharge(p: *const Peer) SendCharge {
    if (!p.has_association) return .{};
    return .{ .charged = p.association.sendCharged() };
}

/// The send-buffer charge of whichever channel holds slot `index`.
pub fn channelSendCharge(p: *const Peer, index: usize) SendCharge {
    if (!p.has_association or index >= p.channels.items.len) return .{};
    const slot = &p.channels.items[index];
    if (!slot.used) return .{};
    const stream = slot.stream orelse return .{};
    return .{ .charged = p.association.streamCharged(stream), .unsent = p.association.bufferedAmount(stream) };
}

/// Slots `channelSendCharge` may report on.
pub fn channelSlots(p: *const Peer) usize {
    return p.channels.items.len;
}

pub fn setBufferedAmountLowThreshold(p: *Peer, ch: Channel, threshold: usize) Allocator.Error!void {
    const slot = p.slotOf(ch) orelse return;
    if (!p.has_association) return;
    try p.association.setBufferedAmountLowThreshold(slot.stream orelse return, threshold);
}

/// Closes gracefully: SCTP shuts down after queued data is delivered, then
/// DTLS sends close_notify. Falls back to `abort` after `close_timeout_ms`.
pub fn close(p: *Peer, now: u64) void {
    switch (p.state) {
        .closing, .closed, .failed => return,
        .connected => {
            p.state = .closing;
            p.close_deadline = now + @as(u64, p.config.close_timeout_ms) * ms;
            p.association.shutdown();
            p.markDirty();
        },
        else => p.abort(),
    }
}

/// Closes immediately, telling the remote with SCTP ABORT and DTLS close_notify.
pub fn abort(p: *Peer) void {
    if (p.state == .closed or p.state == .failed) return;
    if (p.has_association) p.association.abort();
    p.finish(.closed);
}

fn fail(p: *Peer, reason: CloseReason) void {
    if (p.state == .closed or p.state == .failed) return;
    if (p.has_association) p.association.abort();
    p.shutdownTransport();
    p.state = .failed;
    p.close_reason = reason;
    p.markDirty();
}

fn finish(p: *Peer, reason: CloseReason) void {
    if (p.state == .closed or p.state == .failed) return;
    p.shutdownTransport();
    p.state = .closed;
    p.close_reason = reason;
    p.markDirty();
}

fn shutdownTransport(p: *Peer) void {
    if (p.has_association) {
        // Flush what SCTP still has queued (ABORT, SHUTDOWN COMPLETE) before close_notify.
        var buffer: [net.max_datagram]u8 = undefined;
        while (p.pollTransmitForClose(&buffer)) {}
    }
    if (p.has_session) {
        p.session.close();
        if (p.agent.selectedPath()) |path| {
            const headroom = if (path.relay) |relay| relay.headroom(path.remote) else 0;
            var record: [net.max_datagram]u8 = undefined;
            var buffer: [net.max_datagram]u8 = undefined;
            while (p.session.queue.pop(&record)) |queued| {
                if (headroom + queued.data.len + 4 > buffer.len) continue;
                @memcpy(buffer[headroom..][0..queued.data.len], queued.data);
                const t = frame(path, &buffer, queued.data.len);
                p.outbox.push(p.allocator, t.socket, t.to, t.data) catch break;
            }
        }
    }
    p.agent.close(&p.outbox);
    p.close_deadline = null;
    p.connect_deadline = null;
}

fn pollTransmitForClose(p: *Peer, buffer: []u8) bool {
    if (!p.has_session or p.session.state != .connected) return false;
    const path = p.agent.selectedPath() orelse return false;
    const headroom = if (path.relay) |relay| relay.headroom(path.remote) else 0;
    const packet = p.association.pollPacket(p.association.now, &p.plain) orelse return false;
    const len = p.session.write(packet, buffer[headroom .. buffer.len - 4]) catch return false;
    const t = frame(path, buffer, len);
    p.outbox.push(p.allocator, t.socket, t.to, t.data) catch return false;
    return true;
}

pub fn stats(p: *const Peer) Stats {
    const sender = if (p.has_association) (if (p.association.sender) |*s| s else null) else null;
    return .{
        .state = p.state,
        .ice_state = p.agent.state,
        .selected_remote = if (p.agent.selectedPath()) |path| path.remote else null,
        .datagrams_sent = p.datagrams_sent,
        .datagrams_received = p.datagrams_received,
        .bytes_sent = p.bytes_sent,
        .bytes_received = p.bytes_received,
        .smoothed_rtt_ns = if (sender) |s| s.srtt else null,
        .congestion_window = if (sender) |s| s.cwnd else 0,
        .cipher_suite = if (p.has_session and p.session.state == .connected) p.session.cipherSuite() else "",
        .bytes_in_flight = if (sender) |s| s.flight_size else 0,
        .bytes_unacknowledged = if (sender) |s| s.held else 0,
        .interleaving = p.has_association and p.association.interleaving,
    };
}
