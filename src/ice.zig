//! Sans-I/O ICE agent (RFC 8445) for a single data stream with one component,
//! including ICE-lite, trickle (RFC 8838), and consent freshness (RFC 7675).
//!
//! Candidates are grouped by base, one per local socket; replies match by base
//! and remote address, not by the local IP they arrived on.

const std = @import("std");
const net = @import("net.zig");
const stun = @import("stun.zig");
const turn = @import("turn.zig");
const IpAddress = net.IpAddress;
const Allocator = std.mem.Allocator;

const ms = std.time.ns_per_ms;

pub const Foundation = struct {
    pub const capacity = 32;

    bytes: [capacity]u8 = undefined,
    len: u8 = 0,

    pub fn init(text: []const u8) Foundation {
        var f: Foundation = .{ .len = @intCast(@min(text.len, capacity)) };
        @memcpy(f.bytes[0..f.len], text[0..f.len]);
        return f;
    }

    pub fn slice(f: *const Foundation) []const u8 {
        return f.bytes[0..f.len];
    }
};

pub const Candidate = struct {
    kind: Kind,
    address: IpAddress,
    priority: u32,
    foundation: Foundation,
    related: ?IpAddress = null,

    pub const Kind = enum { host, srflx, prflx, relay };

    pub fn computePriority(kind: Kind, local_preference: u16) u32 {
        const type_preference: u32 = switch (kind) {
            .host => 126,
            .prflx => 110,
            .srflx => 100,
            .relay => 0,
        };
        return (type_preference << 24) | (@as(u32, local_preference) << 8) | 255;
    }
};

pub const Role = enum { controlling, controlled };

pub const State = enum { new, checking, connected, disconnected, failed, closed };

pub const Config = struct {
    lite: bool = false,
    stun_servers: []const IpAddress = &.{},
    turn_servers: []const turn.Server = &.{},
    /// Pacing between ordinary checks (Ta). RFC 8445 recommends 50 ms.
    check_interval_ms: u32 = 50,
    max_remote_candidates: u16 = 32,
    max_pairs: u16 = 64,
    consent_interval_ms: u32 = 5000,
    consent_timeout_ms: u32 = 30000,
    /// Set by a sharded `Runtime`: the first ufrag character and the first
    /// transaction ID byte name the shard, which the kernel steers by.
    shard: ?u8 = null,
};

pub const Event = union(enum) {
    candidate: Candidate,
    gathering_complete,
    state: State,
};

/// Where application data goes: from `socket` to `remote`, through the TURN
/// allocation in `relay` when it is set.
pub const Path = struct {
    socket: net.Socket,
    remote: IpAddress,
    relay: ?*turn.Client,
};

const initial_rto_ms = 250;
const max_rto_ms = 3000;
const max_check_attempts = 7;
const max_gather_attempts = 4;
/// How long the controlling agent waits for a better pair before nominating.
const nomination_wait_ms = 100;
/// A pair heard from less recently than this is taken to have stopped
/// working, as browsers judge a connection no longer receiving.
const quiet_ms = 2500;
/// Peer-reflexive candidates learned from requests. Each one earns a
/// triggered check to an address nobody vouched for, so they stay few.
const max_peer_reflexive = 4;

const Credential = struct {
    bytes: [256]u8 = undefined,
    len: u16 = 0,

    fn init(text: []const u8) Credential {
        var c: Credential = .{ .len = @intCast(text.len) };
        @memcpy(c.bytes[0..text.len], text);
        return c;
    }

    fn slice(c: *const Credential) []const u8 {
        return c.bytes[0..c.len];
    }
};

const Base = struct {
    socket: net.Socket,
    ip6: bool,
    local_preference: u16,
    relay: ?*turn.Client = null,
    address: IpAddress,
};

const Pair = struct {
    base: u8,
    remote: u16,
    priority: u64,
    state: enum { waiting, in_progress, succeeded, failed } = .waiting,
    /// Controlling: the next check carries USE-CANDIDATE. Controlled: the peer
    /// asked to nominate this pair, which takes effect once a check succeeds.
    nominate: bool = false,
    nominated: bool = false,
    triggered: bool = false,
    attempts: u8 = 0,
    /// Role the last check claimed, which decides how a 487 is resolved.
    role: Role = .controlling,
    transaction: stun.TransactionId = undefined,
    retransmit_at: u64 = 0,
    /// Last authenticated request or response on this pair.
    heard_at: u64 = 0,
};

const Gather = struct {
    base: u8,
    server: IpAddress,
    transaction: stun.TransactionId,
    attempts: u8 = 0,
    retransmit_at: u64 = 0,
    done: bool = false,
};

pub const Agent = struct {
    allocator: Allocator,
    random: std.Random,
    config: Config,

    role: Role,
    tie_breaker: u64,
    local_ufrag: Credential,
    local_pwd: Credential,
    /// Credentials from before a restart, still answered until the remote
    /// shows it has the new ones, so consent survives slow signaling.
    previous_ufrag: ?Credential = null,
    previous_pwd: ?Credential = null,
    /// A local restart awaits the remote's new credentials. Checks meanwhile
    /// name the old local ufrag, the only one the remote knows.
    restart_pending: bool = false,
    /// A lite agent may move its kept path once, to the first pair the
    /// remote nominates with credentials from a restart.
    lite_reselect: bool = false,
    remote_ufrag: ?Credential = null,
    remote_pwd: ?Credential = null,
    remote_complete: bool = false,

    bases: std.ArrayList(Base) = .empty,
    local: std.ArrayList(Candidate) = .empty,
    remote: std.ArrayList(Candidate) = .empty,
    pairs: std.ArrayList(Pair) = .empty,
    gathers: std.ArrayList(Gather) = .empty,
    relays: std.ArrayList(*turn.Client) = .empty,
    gathering: enum { new, gathering, complete } = .new,

    state: State = .new,
    now: u64 = 0,
    selected: ?u16 = null,
    next_check_at: u64 = 0,
    nominate_at: ?u64 = null,
    consent_at: u64 = 0,
    consent_expires: u64 = 0,
    last_response: u64 = 0,
    consent_transactions: [2]?stun.TransactionId = @splat(null),

    events: std.ArrayList(Event) = .empty,
    event_failed: bool = false,

    pub fn init(allocator: Allocator, random: std.Random, config: Config, role: Role) Agent {
        var agent: Agent = .{
            .allocator = allocator,
            .random = random,
            .config = config,
            .role = if (config.lite) .controlled else role,
            .tie_breaker = random.int(u64),
            .local_ufrag = undefined,
            .local_pwd = undefined,
        };
        agent.generateCredentials();
        return agent;
    }

    pub fn deinit(a: *Agent) void {
        for (a.relays.items) |relay| {
            relay.deinit();
            a.allocator.destroy(relay);
        }
        a.relays.deinit(a.allocator);
        a.bases.deinit(a.allocator);
        a.local.deinit(a.allocator);
        a.remote.deinit(a.allocator);
        a.pairs.deinit(a.allocator);
        a.gathers.deinit(a.allocator);
        a.events.deinit(a.allocator);
    }

    fn generateCredentials(a: *Agent) void {
        const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        var ufrag: [8]u8 = undefined;
        var pwd: [24]u8 = undefined;
        for (&ufrag) |*c| c.* = alphabet[a.random.uintLessThan(u8, alphabet.len)];
        for (&pwd) |*c| c.* = alphabet[a.random.uintLessThan(u8, alphabet.len)];
        if (a.config.shard) |shard| ufrag[0] = 'A' + shard;
        a.local_ufrag = .init(&ufrag);
        a.local_pwd = .init(&pwd);
    }

    fn newTransaction(a: *Agent, id: *stun.TransactionId) void {
        a.random.bytes(id);
        if (a.config.shard) |shard| id[0] = shard;
    }

    pub fn localUfrag(a: *const Agent) []const u8 {
        return a.local_ufrag.slice();
    }

    pub fn localPwd(a: *const Agent) []const u8 {
        return a.local_pwd.slice();
    }

    pub fn localCandidates(a: *const Agent) []const Candidate {
        return a.local.items;
    }

    pub fn gatheringComplete(a: *const Agent) bool {
        return a.gathering == .complete;
    }

    pub fn pollEvent(a: *Agent) ?Event {
        if (a.event_failed) {
            a.event_failed = false;
            a.events.clearRetainingCapacity();
            a.state = .failed;
            return .{ .state = .failed };
        }
        if (a.events.items.len == 0) return null;
        return a.events.orderedRemove(0);
    }

    fn emit(a: *Agent, event: Event) void {
        a.events.append(a.allocator, event) catch {
            if (a.state != .closed) a.event_failed = true;
        };
    }

    fn setState(a: *Agent, state: State) void {
        if (a.state == state or a.state == .closed) return;
        a.state = state;
        a.emit(.{ .state = state });
    }

    pub fn setRole(a: *Agent, role: Role) void {
        if (a.config.lite or a.role == role) return;
        a.role = role;
        // `nominate` means something different in each role, and a pending
        // nomination timer would otherwise stay due forever once controlled.
        a.nominate_at = null;
        for (a.pairs.items) |*p| p.nominate = false;
        a.recomputePriorities();
    }

    /// Starts over with fresh local credentials (RFC 8445 section 9); the
    /// current path and its consent carry on until new checks select another.
    pub fn restart(a: *Agent) void {
        // A restart retried before the answer keeps the credentials the remote knows.
        if (!a.restart_pending) {
            a.previous_ufrag = a.local_ufrag;
            a.previous_pwd = a.local_pwd;
        }
        a.restart_pending = true;
        a.generateCredentials();
        a.remote_complete = false;
    }

    /// The local ufrag from before a restart that is still being answered.
    pub fn previousUfrag(a: *const Agent) ?[]const u8 {
        return if (a.previous_ufrag) |*u| u.slice() else null;
    }

    pub fn setRemoteCredentials(a: *Agent, ufrag: []const u8, pwd: []const u8) error{InvalidCredentials}!void {
        if (ufrag.len == 0 or ufrag.len > 256 or pwd.len == 0 or pwd.len > 256) return error.InvalidCredentials;
        const current = a.remote_ufrag orelse {
            // Checks that arrived before the description keep their pairs.
            a.remote_ufrag = .init(ufrag);
            a.remote_pwd = .init(pwd);
            if (a.state == .new and a.remote.items.len > 0) a.setState(.checking);
            return;
        };
        if (std.mem.eql(u8, current.slice(), ufrag) and std.mem.eql(u8, a.remote_pwd.?.slice(), pwd)) return;
        a.restart_pending = false;

        // New remote credentials mean a restart, so earlier checks are meaningless now.
        const previous = if (a.selected) |index| a.pairs.items[index] else null;
        const previous_remote = if (previous) |p| a.remote.items[p.remote] else null;
        a.pairs.clearRetainingCapacity();
        a.remote.clearRetainingCapacity();
        a.selected = null;
        a.consent_transactions = @splat(null);
        a.nominate_at = null;
        a.remote_complete = false;
        a.remote_ufrag = .init(ufrag);
        a.remote_pwd = .init(pwd);

        if (previous) |p| {
            // Keep the old path usable through the restart as an unconfirmed remote.
            a.remote.appendAssumeCapacity(previous_remote.?);
            a.pairs.appendAssumeCapacity(.{ .base = p.base, .remote = 0, .priority = p.priority, .state = .succeeded });
            a.selected = 0;
            a.lite_reselect = a.config.lite;
        }
    }

    pub fn addRemoteCandidate(a: *Agent, candidate: Candidate) error{ OutOfMemory, TooManyCandidates }!void {
        if (candidate.kind == .prflx or !isUnicast(candidate.address)) return;
        for (a.local.items) |local| if (local.address.eql(&candidate.address)) return;
        for (a.remote.items) |*existing| {
            if (existing.address.eql(&candidate.address)) {
                if (existing.kind == .prflx) {
                    existing.* = candidate;
                    a.recomputePriorities();
                }
                return;
            }
        }
        if (a.remote.items.len >= a.config.max_remote_candidates) return error.TooManyCandidates;
        try a.remote.append(a.allocator, candidate);
        try a.formPairs(@intCast(a.remote.items.len - 1));
        if (a.state == .new and a.remote_pwd != null) a.setState(.checking);
    }

    pub fn endOfRemoteCandidates(a: *Agent) void {
        a.remote_complete = true;
    }

    /// Advertises `address` as a host candidate reachable through `socket`.
    pub fn addHost(a: *Agent, socket: net.Socket, address: IpAddress) error{OutOfMemory}!void {
        const base = try a.baseFor(socket, address);
        for (a.local.items) |existing| {
            if (existing.address.eql(&address)) return;
        }
        const local_preference = a.bases.items[base].local_preference -| @as(u16, @intCast(a.local.items.len));
        var foundation_buffer: [16]u8 = undefined;
        const candidate: Candidate = .{
            .kind = .host,
            .address = address,
            .priority = Candidate.computePriority(.host, local_preference),
            .foundation = .init(foundationOf(&foundation_buffer, .host, address, null)),
        };
        try a.local.append(a.allocator, candidate);
        a.emit(.{ .candidate = candidate });
        try a.formPairsForBase(base);
    }

    fn baseFor(a: *Agent, socket: net.Socket, address: IpAddress) error{OutOfMemory}!u8 {
        for (a.bases.items, 0..) |base, i| {
            if (base.socket == socket and base.relay == null) return @intCast(i);
        }
        const ip6 = net.isIp6(address);
        try a.bases.append(a.allocator, .{
            .socket = socket,
            .ip6 = ip6,
            .local_preference = @as(u16, if (ip6) 60000 else 50000) - @as(u16, @intCast(a.bases.items.len)) * 100,
            .address = address,
        });
        return @intCast(a.bases.items.len - 1);
    }

    /// Starts server-reflexive and relayed gathering from every host base.
    pub fn gather(a: *Agent, now: u64) !void {
        if (a.gathering != .new) return;
        a.gathering = .gathering;
        a.now = now;
        if (!a.config.lite) {
            for (a.bases.items, 0..) |base, i| {
                if (base.relay != null) continue;
                for (a.config.stun_servers) |server| {
                    if (net.isIp6(server) != base.ip6) continue;
                    var gather_entry: Gather = .{ .base = @intCast(i), .server = server, .transaction = undefined };
                    a.newTransaction(&gather_entry.transaction);
                    gather_entry.retransmit_at = now;
                    try a.gathers.append(a.allocator, gather_entry);
                }
                for (a.config.turn_servers) |server| {
                    if (net.isIp6(server.address) != base.ip6) continue;
                    const relay = try a.allocator.create(turn.Client);
                    // Each allocation needs its own local socket; the server keys allocations by it.
                    const socket = net.first_relay + @as(net.Socket, @intCast(a.relays.items.len));
                    relay.* = turn.Client.init(a.allocator, a.random, socket, server);
                    a.relays.append(a.allocator, relay) catch |err| {
                        a.allocator.destroy(relay);
                        return err;
                    };
                }
            }
        }
        a.checkGatheringDone();
    }

    fn checkGatheringDone(a: *Agent) void {
        if (a.gathering != .gathering) return;
        for (a.gathers.items) |g| if (!g.done) return;
        for (a.relays.items) |relay| if (relay.state == .allocating) return;
        a.gathering = .complete;
        a.emit(.gathering_complete);
    }

    fn formPairs(a: *Agent, remote: u16) error{OutOfMemory}!void {
        for (a.bases.items, 0..) |_, base| try a.addPair(@intCast(base), remote);
    }

    fn formPairsForBase(a: *Agent, base: u8) error{OutOfMemory}!void {
        for (a.remote.items, 0..) |_, remote| try a.addPair(base, @intCast(remote));
    }

    fn addPair(a: *Agent, base: u8, remote: u16) error{OutOfMemory}!void {
        if (a.bases.items[base].ip6 != net.isIp6(a.remote.items[remote].address)) return;
        if (a.findPair(base, remote) != null) return;
        if (a.pairs.items.len >= a.config.max_pairs) {
            // Replace the lowest-priority pair that has not been tried yet.
            var lowest: ?usize = null;
            for (a.pairs.items, 0..) |p, i| {
                if (p.state != .waiting or a.selected == @as(?u16, @intCast(i))) continue;
                if (lowest == null or p.priority < a.pairs.items[lowest.?].priority) lowest = i;
            }
            const victim = lowest orelse return;
            const candidate = a.pairPriority(base, remote);
            if (candidate <= a.pairs.items[victim].priority) return;
            a.pairs.items[victim] = .{ .base = base, .remote = remote, .priority = candidate };
            return;
        }
        try a.pairs.append(a.allocator, .{ .base = base, .remote = remote, .priority = a.pairPriority(base, remote) });
    }

    fn findPair(a: *const Agent, base: u8, remote: u16) ?u16 {
        for (a.pairs.items, 0..) |p, i| {
            if (p.base == base and p.remote == remote) return @intCast(i);
        }
        return null;
    }

    fn localPriority(a: *const Agent, base: u8) u32 {
        const b = a.bases.items[base];
        return Candidate.computePriority(if (b.relay != null) .relay else .host, b.local_preference);
    }

    fn pairPriority(a: *const Agent, base: u8, remote: u16) u64 {
        const local: u64 = a.localPriority(base);
        const peer: u64 = a.remote.items[remote].priority;
        const g, const d = if (a.role == .controlling) .{ local, peer } else .{ peer, local };
        return (@min(g, d) << 32) + 2 * @max(g, d) + @intFromBool(g > d);
    }

    fn recomputePriorities(a: *Agent) void {
        for (a.pairs.items) |*p| p.priority = a.pairPriority(p.base, p.remote);
    }

    pub fn selectedPath(a: *const Agent) ?Path {
        const index = a.selected orelse return null;
        if (a.state == .failed or a.state == .closed) return null;
        const p = a.pairs.items[index];
        const base = a.bases.items[p.base];
        return .{ .socket = base.socket, .remote = a.remote.items[p.remote].address, .relay = base.relay };
    }

    /// Whether a pair with `from` exists, verified or not.
    pub fn hasPair(a: *const Agent, socket: net.Socket, relay: ?*turn.Client, from: IpAddress) bool {
        const base = a.baseIndex(socket, relay) orelse return false;
        for (a.pairs.items) |p| {
            if (p.base == base and a.remote.items[p.remote].address.eql(&from)) return true;
        }
        return false;
    }

    /// Whether one of our own checks to `from` got an authenticated answer.
    /// A request proves nothing about its source address, so only this may
    /// unlock DTLS or claim a shared-socket route. ICE-lite agents never
    /// check, so for them an authenticated request is all there is.
    pub fn isVerified(a: *const Agent, socket: net.Socket, relay: ?*turn.Client, from: IpAddress) bool {
        // Nearly every datagram arrives on the selected pair.
        if (a.selected) |index| {
            const p = a.pairs.items[index];
            const base = a.bases.items[p.base];
            if (p.state == .succeeded and base.socket == socket and base.relay == relay and
                a.remote.items[p.remote].address.eql(&from)) return true;
        }
        const base = a.baseIndex(socket, relay) orelse return false;
        for (a.pairs.items) |p| {
            if (p.base != base or !a.remote.items[p.remote].address.eql(&from)) continue;
            if (p.state == .succeeded) return true;
        }
        return false;
    }

    /// Finds the relayed base whose TURN client owns `socket`.
    pub fn relayFor(a: *const Agent, socket: net.Socket, from: IpAddress) ?*turn.Client {
        for (a.relays.items) |relay| {
            if (relay.socket == socket and relay.server.address.eql(&from)) return relay;
        }
        return null;
    }

    /// Feeds a STUN message that arrived on `socket` from `from`, or on a relayed
    /// base when `relay` is set (in which case `from` is the peer address).
    pub fn handleStun(
        a: *Agent,
        now: u64,
        socket: net.Socket,
        relay: ?*turn.Client,
        from: IpAddress,
        m: *const stun.Message,
        outbox: *net.Outbox,
    ) !void {
        if (a.state == .closed) return;
        a.now = now;
        if (relay == null) {
            if (a.relayFor(socket, from)) |client| {
                try client.handleResponse(now, m, outbox);
                try a.afterRelayProgress();
                return;
            }
        }

        const base = a.baseIndex(socket, relay) orelse return;
        switch (m.class) {
            .request => try a.handleRequest(now, base, from, m, outbox),
            .success, .failure => try a.handleResponse(now, base, from, m),
            .indication => {},
        }
    }

    fn baseIndex(a: *const Agent, socket: net.Socket, relay: ?*turn.Client) ?u8 {
        for (a.bases.items, 0..) |base, i| {
            if (relay != null) {
                if (base.relay == relay) return @intCast(i);
            } else if (base.socket == socket and base.relay == null) {
                return @intCast(i);
            }
        }
        return null;
    }

    fn afterRelayProgress(a: *Agent) !void {
        for (a.relays.items) |relay| {
            if (relay.state != .allocated or relay.announced) continue;
            relay.announced = true;
            const address = relay.relayed orelse continue;
            try a.bases.append(a.allocator, .{
                .socket = relay.socket,
                .ip6 = net.isIp6(address),
                .local_preference = 40000 - @as(u16, @intCast(a.bases.items.len)) * 100,
                .relay = relay,
                .address = address,
            });
            const base: u8 = @intCast(a.bases.items.len - 1);
            var foundation_buffer: [16]u8 = undefined;
            const candidate: Candidate = .{
                .kind = .relay,
                .address = address,
                .priority = a.localPriority(base),
                .foundation = .init(foundationOf(&foundation_buffer, .relay, address, relay.server.address)),
                .related = relay.mapped,
            };
            try a.local.append(a.allocator, candidate);
            a.emit(.{ .candidate = candidate });
            try a.formPairsForBase(base);
        }
        a.checkGatheringDone();
    }

    fn handleRequest(a: *Agent, now: u64, base: u8, from: IpAddress, m: *const stun.Message, outbox: *net.Outbox) !void {
        if (m.method != .binding or !m.has_fingerprint or m.unknown_required) return;

        // Unauthenticated requests get no answer, so a spoofed source cannot use us to reflect traffic.
        const username = m.username orelse return;
        const colon = std.mem.indexOfScalar(u8, username, ':') orelse return;
        const local = username[0..colon];
        if (a.previous_ufrag) |*previous| {
            if (std.mem.eql(u8, local, previous.slice())) {
                // The remote has not switched yet: keep its consent on the old credentials.
                if (!m.verifyIntegrity(a.previous_pwd.?.slice())) return;
                try a.respondWith(base, from, m, null, a.previous_pwd.?.slice(), outbox);
                if (a.config.lite and a.isSelected(base, from)) a.refreshConsent(now);
                return;
            }
        }
        if (!std.mem.eql(u8, local, a.local_ufrag.slice())) return;
        if (a.remote_ufrag) |remote| {
            if (!std.mem.eql(u8, username[colon + 1 ..], remote.slice())) return;
        }
        if (!m.verifyIntegrity(a.local_pwd.slice())) return;
        a.previous_ufrag = null;
        a.previous_pwd = null;

        if (!a.config.lite) {
            if (a.role == .controlling and m.ice_controlling != null) {
                if (a.tie_breaker >= m.ice_controlling.?) return a.respond(base, from, m, 487, outbox);
                a.setRole(.controlled);
            } else if (a.role == .controlled and m.ice_controlled != null) {
                if (a.tie_breaker >= m.ice_controlled.?) {
                    a.setRole(.controlling);
                } else return a.respond(base, from, m, 487, outbox);
            }
        }
        try a.respond(base, from, m, null, outbox);

        const remote = a.remoteFor(from, m.priority orelse 0) catch |err| switch (err) {
            error.TooManyCandidates => return,
            error.OutOfMemory => return error.OutOfMemory,
        };
        try a.addPair(base, remote);
        const index = a.findPair(base, remote) orelse return;
        const pair = &a.pairs.items[index];
        pair.heard_at = now;

        if (a.config.lite) {
            // A lite agent never checks, so the first authenticated request
            // picks the path for good; later ones cannot redirect our traffic.
            pair.state = .succeeded;
            if (a.selected == null or (a.lite_reselect and m.use_candidate)) {
                a.lite_reselect = false;
                if (a.selected != index) {
                    pair.nominated = m.use_candidate;
                    a.select(now, index);
                }
            }
            if (a.selected == index) {
                if (m.use_candidate) pair.nominated = true;
                a.refreshConsent(now);
            }
            return;
        }

        if (m.use_candidate and a.role == .controlled) {
            if (pair.state == .succeeded) {
                pair.nominated = true;
                a.select(now, index);
            } else {
                pair.nominate = true;
            }
        }

        // Triggered check (RFC 8445 section 7.3.1.4).
        switch (pair.state) {
            .waiting, .failed => {
                if (a.remote_ufrag == null) {
                    // The authenticated request beat the answer. Check this path
                    // before ordinary pairs once the remote password is known.
                    pair.triggered = true;
                    return;
                }
                pair.attempts = 0;
                try a.sendCheck(now, index, outbox);
            },
            .in_progress, .succeeded => {},
        }
    }

    fn remoteFor(a: *Agent, address: IpAddress, priority: u32) error{ OutOfMemory, TooManyCandidates }!u16 {
        var peer_reflexive: usize = 0;
        for (a.remote.items, 0..) |c, i| {
            if (c.address.eql(&address)) return @intCast(i);
            if (c.kind == .prflx) peer_reflexive += 1;
        }
        if (a.remote.items.len >= a.config.max_remote_candidates or peer_reflexive >= max_peer_reflexive)
            return error.TooManyCandidates;
        var foundation_buffer: [16]u8 = undefined;
        try a.remote.append(a.allocator, .{
            .kind = .prflx,
            .address = address,
            .priority = priority,
            .foundation = .init(foundationOf(&foundation_buffer, .prflx, address, null)),
        });
        return @intCast(a.remote.items.len - 1);
    }

    fn isSelected(a: *const Agent, base: u8, from: IpAddress) bool {
        const p = a.pairs.items[a.selected orelse return false];
        return p.base == base and a.remote.items[p.remote].address.eql(&from);
    }

    fn respond(a: *Agent, base: u8, to: IpAddress, request: *const stun.Message, error_code: ?u16, outbox: *net.Outbox) !void {
        return a.respondWith(base, to, request, error_code, a.local_pwd.slice(), outbox);
    }

    fn respondWith(a: *Agent, base: u8, to: IpAddress, request: *const stun.Message, error_code: ?u16, pwd: []const u8, outbox: *net.Outbox) !void {
        const space = try outbox.reserve(a.allocator, 160);
        const class: stun.Class = if (error_code == null) .success else .failure;
        var b = try stun.Builder.init(space, .binding, class, &request.transaction_id);
        if (error_code) |code| {
            try b.addErrorCode(code, "Role Conflict");
        } else {
            try b.addXorAddress(.xor_mapped_address, to);
        }
        try b.addIntegrity(pwd);
        try b.addFingerprint();
        try a.commit(base, to, b.finish().len, outbox);
    }

    /// Commits a STUN message written at the start of the reserved space,
    /// wrapping it for TURN when the base is relayed.
    fn commit(a: *Agent, base: u8, to: IpAddress, len: usize, outbox: *net.Outbox) !void {
        const b = a.bases.items[base];
        if (b.relay) |relay| {
            const space = outbox.bytes.unusedCapacitySlice();
            var copy: [512]u8 = undefined;
            @memcpy(copy[0..len], space[0..len]);
            return relay.sendTo(a.now, to, copy[0..len], outbox);
        }
        outbox.commit(b.socket, to, len);
    }

    fn handleResponse(a: *Agent, now: u64, base: u8, from: IpAddress, m: *const stun.Message) !void {
        if (m.method != .binding or m.unknown_required) return;

        for (a.gathers.items) |*g| {
            if (g.done or !std.mem.eql(u8, &g.transaction, &m.transaction_id)) continue;
            if (g.base != base or !g.server.eql(&from)) return;
            g.done = true;
            if (m.class == .success) {
                if (m.xor_mapped_address orelse m.mapped_address) |mapped| try a.addReflexive(g.base, mapped, g.server);
            }
            a.checkGatheringDone();
            return;
        }

        const pwd = if (a.remote_pwd) |p| p.slice() else return;
        if (!m.has_fingerprint or !m.verifyIntegrity(pwd)) return;

        for (&a.consent_transactions) |*pending| {
            const id = pending.* orelse continue;
            if (!std.mem.eql(u8, &id, &m.transaction_id)) continue;
            const index = a.selected orelse return;
            const p = a.pairs.items[index];
            if (m.class != .success or p.base != base or !a.remote.items[p.remote].address.eql(&from)) return;
            pending.* = null;
            a.pairs.items[index].heard_at = now;
            a.refreshConsent(now);
            return;
        }

        const index = for (a.pairs.items, 0..) |p, i| {
            if (p.state == .in_progress and std.mem.eql(u8, &p.transaction, &m.transaction_id)) break i;
        } else return;
        const pair = &a.pairs.items[index];

        // Responses must come back on the same 5-tuple the check went out on.
        if (pair.base != base or !a.remote.items[pair.remote].address.eql(&from)) {
            a.failCheck(pair, now);
            return;
        }

        if (m.class == .failure) {
            if (m.error_code == 487) {
                // Leave the role this check claimed, not the current one, or a
                // second 487 for the same conflict flips back (RFC 8445 section 7.2.5.1).
                if (a.role == pair.role) a.setRole(if (pair.role == .controlling) .controlled else .controlling);
                // Retry through the paced checklist, never in a response loop.
                pair.state = .waiting;
                a.next_check_at = @max(a.next_check_at, now + @as(u64, a.config.check_interval_ms) * ms);
            } else {
                a.failCheck(pair, now);
            }
            return;
        }

        pair.state = .succeeded;
        pair.heard_at = now;
        a.last_response = now;
        const sent_nomination = pair.nominate;
        if (a.role == .controlling) {
            if (sent_nomination) {
                pair.nominated = true;
                a.select(now, @intCast(index));
            } else if (!a.hasNomination()) {
                a.scheduleNomination(now);
            }
        } else {
            if (sent_nomination) {
                pair.nominated = true;
                a.select(now, @intCast(index));
            } else if (a.selected == null) {
                // Data may flow on a valid pair before the controlling side nominates one.
                a.select(now, @intCast(index));
            }
        }
    }

    pub fn addServerReflexive(a: *Agent, socket: net.Socket, mapped: IpAddress) error{OutOfMemory}!void {
        const base = a.baseIndex(socket, null) orelse return;
        try a.addReflexive(base, mapped, mapped);
    }

    fn addReflexive(a: *Agent, base: u8, mapped: IpAddress, server: IpAddress) error{OutOfMemory}!void {
        for (a.local.items) |c| {
            if (c.address.eql(&mapped)) return;
        }
        var foundation_buffer: [16]u8 = undefined;
        const candidate: Candidate = .{
            .kind = .srflx,
            .address = mapped,
            .priority = Candidate.computePriority(.srflx, a.bases.items[base].local_preference),
            .foundation = .init(foundationOf(&foundation_buffer, .srflx, a.bases.items[base].address, server)),
            .related = a.bases.items[base].address,
        };
        try a.local.append(a.allocator, candidate);
        a.emit(.{ .candidate = candidate });
    }

    fn failCheck(a: *Agent, pair: *Pair, now: u64) void {
        pair.state = .failed;
        if (pair.nominate) {
            pair.nominate = false;
            if (a.role == .controlling) a.scheduleNomination(now);
        }
        a.checkFailure();
    }

    fn hasNomination(a: *const Agent) bool {
        for (a.pairs.items) |p| {
            if (p.nominated or p.nominate) return true;
        }
        return false;
    }

    fn scheduleNomination(a: *Agent, now: u64) void {
        const best = a.bestSucceeded() orelse return;
        for (a.pairs.items) |p| {
            if ((p.state == .waiting or p.state == .in_progress) and p.priority > a.pairs.items[best].priority) {
                if (a.nominate_at == null) a.nominate_at = now + nomination_wait_ms * ms;
                return;
            }
        }
        a.nominate_at = now;
    }

    fn bestSucceeded(a: *const Agent) ?u16 {
        var best: ?u16 = null;
        for (a.pairs.items, 0..) |p, i| {
            if (p.state != .succeeded) continue;
            if (best == null or p.priority > a.pairs.items[best.?].priority) best = @intCast(i);
        }
        return best;
    }

    fn select(a: *Agent, now: u64, index: u16) void {
        if (a.selected) |current| {
            const p = a.pairs.items[current];
            // A nominated pair only gives way to a better nominated pair, or
            // to one the remote nominates after the current one went quiet:
            // a remote whose NAT rebinds keeps checking from a new address
            // that pairs at no higher priority, and the old path is dead.
            if (current == index) {
                a.setState(.connected);
                return;
            }
            if (p.nominated and !a.pairs.items[index].nominated) return;
            if (p.nominated and p.priority >= a.pairs.items[index].priority and now -| p.heard_at <= quiet_ms * ms) return;
        }
        a.selected = index;
        a.consent_transactions = @splat(null);
        a.refreshConsent(now);
        a.consent_at = now + a.consentInterval();
        a.setState(.connected);
    }

    fn refreshConsent(a: *Agent, now: u64) void {
        a.last_response = now;
        a.consent_expires = now + @as(u64, a.config.consent_timeout_ms) * ms;
        if (a.state == .disconnected) a.setState(.connected);
    }

    fn consentInterval(a: *Agent) u64 {
        // RFC 7675 section 5.1: randomize between 0.8 and 1.2 of the period.
        const base: u64 = @as(u64, a.config.consent_interval_ms) * ms;
        return base * 8 / 10 + a.random.uintLessThan(u64, base * 4 / 10 + 1);
    }

    fn checkFailure(a: *Agent) void {
        if (a.selected != null or !a.remote_complete or a.gathering != .complete) return;
        for (a.pairs.items) |p| {
            if (p.state != .failed) return;
        }
        a.setState(.failed);
    }

    fn sendCheck(a: *Agent, now: u64, index: u16, outbox: *net.Outbox) !void {
        const remote_ufrag = if (a.remote_ufrag) |u| u.slice() else return;
        const pair = &a.pairs.items[index];
        if (pair.attempts == 0) a.newTransaction(&pair.transaction);
        pair.triggered = false;
        pair.state = .in_progress;
        pair.role = a.role;
        pair.attempts += 1;
        const rto: u64 = @min(@as(u64, initial_rto_ms) << @intCast(pair.attempts - 1), max_rto_ms);
        pair.retransmit_at = now + rto * ms;

        try a.writeCheck(pair.base, a.remote.items[pair.remote].address, &pair.transaction, remote_ufrag, pair.nominate, outbox);
    }

    fn writeCheck(
        a: *Agent,
        base: u8,
        to: IpAddress,
        transaction: *const stun.TransactionId,
        remote_ufrag: []const u8,
        use_candidate: bool,
        outbox: *net.Outbox,
    ) !void {
        const space = try outbox.reserve(a.allocator, 512);
        var b = try stun.Builder.init(space, .binding, .request, transaction);
        var username: [513]u8 = undefined;
        const local = if (a.restart_pending and a.previous_ufrag != null) &a.previous_ufrag.? else &a.local_ufrag;
        const name = std.fmt.bufPrint(&username, "{s}:{s}", .{ remote_ufrag, local.slice() }) catch unreachable;
        try b.add(.username, name);
        try b.addU32(.priority, Candidate.computePriority(.prflx, a.bases.items[base].local_preference));
        if (a.role == .controlling) {
            try b.addU64(.ice_controlling, a.tie_breaker);
            if (use_candidate) try b.addFlag(.use_candidate);
        } else {
            try b.addU64(.ice_controlled, a.tie_breaker);
        }
        try b.addIntegrity(a.remote_pwd.?.slice());
        try b.addFingerprint();
        try a.commit(base, to, b.finish().len, outbox);
    }

    pub fn timeout(a: *const Agent) ?u64 {
        if (a.state == .closed or a.state == .failed) return null;
        var next: ?u64 = null;
        const consider = struct {
            fn f(current: *?u64, at: u64) void {
                if (current.* == null or at < current.*.?) current.* = at;
            }
        }.f;

        for (a.gathers.items) |g| {
            if (!g.done) consider(&next, g.retransmit_at);
        }
        for (a.relays.items) |relay| {
            if (relay.timeout()) |at| consider(&next, at);
        }
        if (a.config.lite) {
            if (a.selected != null) consider(&next, a.consent_expires);
            return next;
        }
        if (a.remote_ufrag != null) {
            const pacing = !a.hasNomination();
            for (a.pairs.items) |p| {
                if (p.state == .in_progress) consider(&next, p.retransmit_at);
                if (p.state == .waiting and (pacing or p.triggered)) consider(&next, a.next_check_at);
            }
        }
        if (a.nominate_at) |at| consider(&next, at);
        if (a.selected != null) {
            consider(&next, a.consent_at);
            consider(&next, a.consent_expires);
        }
        return next;
    }

    pub fn handleTimeout(a: *Agent, now: u64, outbox: *net.Outbox) !void {
        if (a.state == .closed) return;
        a.now = now;

        for (a.gathers.items) |*g| {
            if (g.done or now < g.retransmit_at) continue;
            if (g.attempts == max_gather_attempts) {
                g.done = true;
                continue;
            }
            g.attempts += 1;
            g.retransmit_at = now + (@as(u64, initial_rto_ms) << @intCast(g.attempts - 1)) * ms;
            const space = try outbox.reserve(a.allocator, 64);
            var b = try stun.Builder.init(space, .binding, .request, &g.transaction);
            try b.addFingerprint();
            outbox.commit(a.bases.items[g.base].socket, g.server, b.finish().len);
        }
        // One relay's trouble must not hold up the others, the checks, or consent.
        for (a.relays.items) |relay| relay.handleTimeout(now, outbox) catch {};
        try a.afterRelayProgress();
        a.checkGatheringDone();

        if (a.selected != null and now >= a.consent_expires) {
            // RFC 7675 section 5.1: stop sending once consent is gone.
            a.setState(.failed);
            return;
        }

        if (!a.config.lite) {
            try a.runChecks(now, outbox);
            if (a.selected != null and now >= a.consent_at) try a.sendConsent(now, outbox);
        }
        if (a.selected != null and a.state == .connected and
            now -| a.last_response > 2 * @as(u64, a.config.consent_interval_ms) * ms)
        {
            a.setState(.disconnected);
        }
    }

    fn runChecks(a: *Agent, now: u64, outbox: *net.Outbox) !void {
        if (a.remote_ufrag == null) return;

        for (a.pairs.items, 0..) |*p, i| {
            if (p.state != .in_progress or now < p.retransmit_at) continue;
            if (p.attempts >= max_check_attempts) {
                a.failCheck(p, now);
                continue;
            }
            try a.sendCheck(now, @intCast(i), outbox);
        }

        if (a.nominate_at) |at| if (now >= at) {
            a.nominate_at = null;
            if (a.role == .controlling) {
                if (a.bestSucceeded()) |best| {
                    const p = &a.pairs.items[best];
                    p.nominate = true;
                    p.attempts = 0;
                    try a.sendCheck(now, best, outbox);
                }
            }
        };

        if (now < a.next_check_at) return;
        const nominated = a.hasNomination();
        var best: ?u16 = null;
        for (a.pairs.items, 0..) |p, i| {
            if (p.state != .waiting) continue;
            if (p.triggered) {
                best = @intCast(i);
                break;
            }
            if (nominated) continue;
            if (best == null or p.priority > a.pairs.items[best.?].priority) best = @intCast(i);
        }
        if (best) |index| {
            a.pairs.items[index].attempts = 0;
            try a.sendCheck(now, index, outbox);
            a.next_check_at = now + @as(u64, a.config.check_interval_ms) * ms;
        }
    }

    fn sendConsent(a: *Agent, now: u64, outbox: *net.Outbox) !void {
        a.consent_at = now + a.consentInterval();
        const remote_ufrag = if (a.remote_ufrag) |u| u.slice() else return;
        const p = a.pairs.items[a.selected.?];
        var id: stun.TransactionId = undefined;
        a.newTransaction(&id);
        // Keeping the nomination on the selected pair's checks, as browsers
        // do, lets the controlled side follow us if our NAT rebinds.
        try a.writeCheck(p.base, a.remote.items[p.remote].address, &id, remote_ufrag, p.nominated, outbox);
        a.consent_transactions[1] = a.consent_transactions[0];
        a.consent_transactions[0] = id;
    }

    pub fn close(a: *Agent, outbox: *net.Outbox) void {
        for (a.relays.items) |relay| relay.deallocate(outbox);
        a.setState(.closed);
    }
};

/// Signaled candidates go nowhere useful, or somewhere they should not, when
/// they name port 0, an unspecified address, or a multicast or broadcast group.
fn isUnicast(address: IpAddress) bool {
    if (address.getPort() == 0) return false;
    return switch (address) {
        .ip4 => |ip| !std.mem.allEqual(u8, &ip.bytes, 0) and ip.bytes[0] < 224,
        .ip6 => |ip| !std.mem.allEqual(u8, &ip.bytes, 0) and ip.bytes[0] != 0xff and std.Io.net.Ip4Address.fromIp6(ip) == null,
    };
}

fn foundationOf(buffer: *[16]u8, kind: Candidate.Kind, base: IpAddress, server: ?IpAddress) []const u8 {
    var hash = std.hash.Wyhash.init(@backingInt(kind));
    switch (base) {
        .ip4 => |ip| hash.update(&ip.bytes),
        .ip6 => |ip| hash.update(&ip.bytes),
    }
    if (server) |s| switch (s) {
        .ip4 => |ip| hash.update(&ip.bytes),
        .ip6 => |ip| hash.update(&ip.bytes),
    };
    return std.fmt.bufPrint(buffer, "{d}", .{@as(u32, @truncate(hash.final()))}) catch unreachable;
}

const testing = std.testing;

const TestNet = struct {
    a: *Agent,
    b: *Agent,
    a_out: net.Outbox = .init(64),
    b_out: net.Outbox = .init(64),
    a_address: IpAddress,
    b_address: IpAddress,
    now: u64 = 0,
    /// Percentage of datagrams lost.
    loss: u8 = 0,
    rng: std.Random.DefaultPrng = .init(99),

    fn deinit(t: *TestNet) void {
        t.a_out.deinit(testing.allocator);
        t.b_out.deinit(testing.allocator);
    }

    fn deliver(t: *TestNet, from: *net.Outbox, from_address: IpAddress, to: *Agent, to_out: *net.Outbox) !void {
        var buffer: [net.max_datagram]u8 = undefined;
        while (from.pop(&buffer)) |datagram| {
            if (t.rng.random().uintLessThan(u8, 100) < t.loss) continue;
            const m = try stun.parse(datagram.data);
            try to.handleStun(t.now, datagram.socket, null, from_address, &m, to_out);
        }
    }

    /// Fires a due timer. Handling a timeout must always move it into the
    /// future; a deadline left in the past makes the caller spin.
    fn tick(t: *TestNet, agent: *Agent, out: *net.Outbox) !void {
        const at = agent.timeout() orelse return;
        if (at > t.now) return;
        try agent.handleTimeout(t.now, out);
        if (agent.timeout()) |next| try testing.expect(next > t.now);
    }

    fn run(t: *TestNet, until_ns: u64) !void {
        while (t.now < until_ns) {
            try t.deliver(&t.a_out, t.a_address, t.b, &t.b_out);
            try t.deliver(&t.b_out, t.b_address, t.a, &t.a_out);
            const next = @min(t.a.timeout() orelse until_ns, t.b.timeout() orelse until_ns);
            if (t.a_out.isEmpty() and t.b_out.isEmpty()) t.now = @max(t.now, @min(next, until_ns));
            try t.tick(t.a, &t.a_out);
            try t.tick(t.b, &t.b_out);
            if (t.a.state == .connected and t.b.state == .connected and
                t.a.selected != null and t.a.pairs.items[t.a.selected.?].nominated and
                t.b.selected != null and t.b.pairs.items[t.b.selected.?].nominated) return;
        }
    }
};

fn connectAgents(a: *Agent, b: *Agent, a_address: IpAddress, b_address: IpAddress, loss: u8) !TestNet {
    try a.addHost(net.host_ip4, a_address);
    try b.addHost(net.host_ip4, b_address);
    try a.gather(0);
    try b.gather(0);
    try a.setRemoteCredentials(b.localUfrag(), b.localPwd());
    try b.setRemoteCredentials(a.localUfrag(), a.localPwd());
    try a.addRemoteCandidate(b.localCandidates()[0]);
    a.endOfRemoteCandidates();
    // The controlled side learns nothing in advance and must discover a peer-reflexive remote.
    var t: TestNet = .{ .a = a, .b = b, .a_address = a_address, .b_address = b_address, .loss = loss };
    try t.run(20 * std.time.ns_per_s);
    return t;
}

test "ICE event allocation failure reports a terminal state without a timer" {
    var seed = std.Random.DefaultPrng.init(7);
    var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    var a = Agent.init(failing.allocator(), seed.random(), .{}, .controlled);
    defer a.deinit();
    a.nominate_at = 0;
    a.setState(.checking);
    try testing.expectEqual(State.failed, a.pollEvent().?.state);
    try testing.expect(a.pollEvent() == null);
    try testing.expect(a.timeout() == null);
}

test "a failed controlled nomination releases the remaining checklist" {
    var seed = std.Random.DefaultPrng.init(21);
    var a = Agent.init(testing.allocator, seed.random(), .{}, .controlled);
    defer a.deinit();
    var b = Agent.init(testing.allocator, seed.random(), .{}, .controlling);
    defer b.deinit();
    try a.addHost(net.host_ip4, try IpAddress.parse("10.0.0.1", 1000));
    try b.addHost(net.host_ip4, try IpAddress.parse("10.0.0.2", 2000));
    try a.setRemoteCredentials(b.localUfrag(), b.localPwd());
    var other = b.localCandidates()[0];
    try a.addRemoteCandidate(other);
    other.address.setPort(3000);
    try a.addRemoteCandidate(other);
    const first = &a.pairs.items[0];
    first.nominate = true;
    first.state = .in_progress;
    first.attempts = max_check_attempts;
    first.retransmit_at = 0;
    var out: net.Outbox = .init(64);
    defer out.deinit(testing.allocator);
    try a.runChecks(0, &out);
    try testing.expect(a.pairs.items[1].state == .in_progress);
}

test "full agents connect and nominate" {
    var seed = std.Random.DefaultPrng.init(1);
    var a = Agent.init(testing.allocator, seed.random(), .{}, .controlling);
    defer a.deinit();
    var b = Agent.init(testing.allocator, seed.random(), .{}, .controlled);
    defer b.deinit();

    var t = try connectAgents(&a, &b, try IpAddress.parse("10.0.0.1", 1000), try IpAddress.parse("10.0.0.2", 2000), 0);
    defer t.deinit();
    try testing.expectEqual(State.connected, a.state);
    try testing.expectEqual(State.connected, b.state);
    try testing.expect(a.selectedPath().?.remote.eql(&t.b_address));
    try testing.expect(b.selectedPath().?.remote.eql(&t.a_address));
    try testing.expectEqual(Candidate.Kind.prflx, b.remote.items[0].kind);
}

test "a check received before the answer precedes higher priority host pairs" {
    var seed = std.Random.DefaultPrng.init(9);
    var a = Agent.init(testing.allocator, seed.random(), .{}, .controlling);
    defer a.deinit();
    var b = Agent.init(testing.allocator, seed.random(), .{}, .controlled);
    defer b.deinit();
    var t: TestNet = .{
        .a = &a,
        .b = &b,
        .a_address = try IpAddress.parse("10.0.0.1", 1000),
        .b_address = try IpAddress.parse("10.0.0.2", 2000),
    };
    defer t.deinit();
    try a.addHost(net.host_ip4, t.a_address);
    try b.addHost(net.host_ip4, t.b_address);
    try b.setRemoteCredentials(a.localUfrag(), a.localPwd());
    try b.addRemoteCandidate(a.localCandidates()[0]);
    try t.tick(&b, &t.b_out);
    try t.deliver(&t.b_out, t.b_address, &a, &t.a_out);
    try t.deliver(&t.a_out, t.a_address, &b, &t.b_out);

    try a.setRemoteCredentials(b.localUfrag(), b.localPwd());
    var other = b.localCandidates()[0];
    other.address = try IpAddress.parse("10.0.0.3", 2000);
    other.priority += 1;
    try a.addRemoteCandidate(other);
    try a.addRemoteCandidate(b.localCandidates()[0]);
    try t.tick(&a, &t.a_out);
    var buffer: [net.max_datagram]u8 = undefined;
    const first = t.a_out.pop(&buffer) orelse return error.MissingCheck;
    try testing.expect(first.to.eql(&t.b_address));
}

test "role conflict resolves to one controlling agent" {
    var seed = std.Random.DefaultPrng.init(2);
    var a = Agent.init(testing.allocator, seed.random(), .{}, .controlling);
    defer a.deinit();
    var b = Agent.init(testing.allocator, seed.random(), .{}, .controlling);
    defer b.deinit();
    try b.addHost(net.host_ip4, try IpAddress.parse("10.0.0.2", 2000));
    try b.setRemoteCredentials(a.localUfrag(), a.localPwd());
    try b.addRemoteCandidate(.{
        .kind = .host,
        .address = try IpAddress.parse("10.0.0.1", 1000),
        .priority = Candidate.computePriority(.host, 1),
        .foundation = .init("x"),
    });

    var t = try connectAgents(&a, &b, try IpAddress.parse("10.0.0.1", 1000), try IpAddress.parse("10.0.0.2", 2000), 0);
    defer t.deinit();
    try testing.expect(a.role != b.role);
    try testing.expectEqual(State.connected, a.state);
    try testing.expectEqual(State.connected, b.state);
}

test "connects despite loss" {
    var seed = std.Random.DefaultPrng.init(3);
    var a = Agent.init(testing.allocator, seed.random(), .{}, .controlling);
    defer a.deinit();
    var b = Agent.init(testing.allocator, seed.random(), .{}, .controlled);
    defer b.deinit();

    var t = try connectAgents(&a, &b, try IpAddress.parse("10.0.0.1", 1000), try IpAddress.parse("10.0.0.2", 2000), 30);
    defer t.deinit();
    try testing.expectEqual(State.connected, a.state);
    try testing.expectEqual(State.connected, b.state);
}

test "lite agent answers and follows nomination" {
    var seed = std.Random.DefaultPrng.init(4);
    var a = Agent.init(testing.allocator, seed.random(), .{}, .controlling);
    defer a.deinit();
    var b = Agent.init(testing.allocator, seed.random(), .{ .lite = true }, .controlling);
    defer b.deinit();
    try testing.expectEqual(Role.controlled, b.role);

    var t = try connectAgents(&a, &b, try IpAddress.parse("10.0.0.1", 1000), try IpAddress.parse("10.0.0.2", 2000), 0);
    defer t.deinit();
    try testing.expectEqual(State.connected, b.state);
    try testing.expect(b.pairs.items[b.selected.?].nominated);
}

test "consent expires without responses" {
    var seed = std.Random.DefaultPrng.init(5);
    var a = Agent.init(testing.allocator, seed.random(), .{}, .controlling);
    defer a.deinit();
    var b = Agent.init(testing.allocator, seed.random(), .{}, .controlled);
    defer b.deinit();

    var t = try connectAgents(&a, &b, try IpAddress.parse("10.0.0.1", 1000), try IpAddress.parse("10.0.0.2", 2000), 0);
    defer t.deinit();
    try testing.expectEqual(State.connected, a.state);

    var saw_disconnected = false;
    const start = t.now;
    while (t.now < start + 40 * std.time.ns_per_s and a.state != .failed) {
        t.now = a.timeout().?;
        try a.handleTimeout(t.now, &t.a_out);
        var sink: [net.max_datagram]u8 = undefined;
        while (t.a_out.pop(&sink)) |_| {}
        if (a.state == .disconnected) saw_disconnected = true;
    }
    try testing.expect(saw_disconnected);
    try testing.expectEqual(State.failed, a.state);
    try testing.expect(t.now - start <= 31 * std.time.ns_per_s);
}

/// Hands every datagram in `from` to `to` as if it came from `source`.
fn deliverFrom(now: u64, from: *net.Outbox, source: IpAddress, to: *Agent, to_out: *net.Outbox) !usize {
    var buffer: [net.max_datagram]u8 = undefined;
    var count: usize = 0;
    while (from.pop(&buffer)) |datagram| {
        const m = try stun.parse(datagram.data);
        try to.handleStun(now, datagram.socket, null, source, &m, to_out);
        count += 1;
    }
    return count;
}

fn drain(outbox: *net.Outbox) usize {
    var buffer: [net.max_datagram]u8 = undefined;
    var count: usize = 0;
    while (outbox.pop(&buffer)) |_| count += 1;
    return count;
}

test "a role change cancels a pending nomination" {
    var seed = std.Random.DefaultPrng.init(6);
    var a = Agent.init(testing.allocator, seed.random(), .{}, .controlling);
    defer a.deinit();
    a.nominate_at = 5 * ms;
    a.setRole(.controlled);
    try testing.expect(a.nominate_at == null);
    try testing.expect(a.timeout() == null);
}

test "a second 487 for the same conflict keeps the new role" {
    var seed = std.Random.DefaultPrng.init(7);
    var a = Agent.init(testing.allocator, seed.random(), .{}, .controlling);
    defer a.deinit();
    var b = Agent.init(testing.allocator, seed.random(), .{}, .controlled);
    defer b.deinit();
    const a_address = try IpAddress.parse("10.0.0.1", 1000);
    try a.addHost(net.host_ip4, a_address);
    try a.setRemoteCredentials(b.localUfrag(), b.localPwd());
    for ([_]u16{ 2000, 2001 }) |port| try a.addRemoteCandidate(.{
        .kind = .host,
        .address = try IpAddress.parse("10.0.0.2", port),
        .priority = Candidate.computePriority(.host, port),
        .foundation = .init("x"),
    });
    var out: net.Outbox = .init(64);
    defer out.deinit(testing.allocator);
    try a.sendCheck(0, 0, &out);
    try a.sendCheck(0, 1, &out);
    _ = drain(&out);

    for (0..2) |i| {
        var buffer: [256]u8 = undefined;
        var builder = try stun.Builder.init(&buffer, .binding, .failure, &a.pairs.items[i].transaction);
        try builder.addErrorCode(487, "Role Conflict");
        try builder.addIntegrity(b.localPwd());
        try builder.addFingerprint();
        const m = try stun.parse(builder.finish());
        try a.handleStun(0, net.host_ip4, null, a.remote.items[a.pairs.items[i].remote].address, &m, &out);
        try testing.expectEqual(Role.controlled, a.role);
    }
    try testing.expectEqual(0, drain(&out));
    const interval = @as(u64, a.config.check_interval_ms) * ms;
    try testing.expectEqual(interval, a.timeout().?);
    try a.handleTimeout(interval, &out);
    try testing.expectEqual(1, drain(&out));
    try testing.expectEqual(2 * interval, a.timeout().?);
}

test "mapped and self candidates cannot consume the remote candidate budget" {
    var seed = std.Random.DefaultPrng.init(19);
    var a = Agent.init(testing.allocator, seed.random(), .{ .max_remote_candidates = 1 }, .controlled);
    defer a.deinit();
    const local: IpAddress = .{ .ip4 = .loopback(2000) };
    try a.addHost(net.host_ip4, local);
    var candidate = a.localCandidates()[0];
    try a.addRemoteCandidate(candidate);
    candidate.address = .{ .ip6 = .fromIp4(.loopback(2001)) };
    try a.addRemoteCandidate(candidate);
    try testing.expectEqual(0, a.remote.items.len);
    candidate.address = .{ .ip4 = .loopback(2001) };
    try a.addRemoteCandidate(candidate);
    try testing.expectEqual(1, a.remote.items.len);
}

test "consent responses are single use and cannot cross ICE generations" {
    var seed = std.Random.DefaultPrng.init(21);
    var a = Agent.init(testing.allocator, seed.random(), .{}, .controlling);
    defer a.deinit();
    var b = Agent.init(testing.allocator, seed.random(), .{}, .controlled);
    defer b.deinit();
    var t = try connectAgents(&a, &b, try IpAddress.parse("10.0.0.1", 1000), try IpAddress.parse("10.0.0.2", 2000), 0);
    defer t.deinit();
    _ = drain(&t.a_out);
    _ = drain(&t.b_out);
    for ([_]bool{ false, true }) |restart| {
        t.now += std.time.ns_per_s;
        try b.sendConsent(t.now, &t.b_out);
        _ = try deliverFrom(t.now, &t.b_out, t.b_address, &a, &t.a_out);
        var buffer: [net.max_datagram]u8 = undefined;
        const response = try stun.parse(t.a_out.pop(&buffer).?.data);
        if (restart) {
            try b.setRemoteCredentials("newufrag", a.localPwd());
        } else {
            try b.handleStun(t.now, net.host_ip4, null, t.a_address, &response, &t.b_out);
            try testing.expectEqual(t.now, b.last_response);
        }
        const expires = b.consent_expires;
        try b.handleStun(t.now + ms, net.host_ip4, null, t.a_address, &response, &t.b_out);
        try testing.expectEqual(expires, b.consent_expires);
    }
}

test "an ICE restart keeps answering the old credentials" {
    var seed = std.Random.DefaultPrng.init(8);
    var a = Agent.init(testing.allocator, seed.random(), .{}, .controlling);
    defer a.deinit();
    var b = Agent.init(testing.allocator, seed.random(), .{}, .controlled);
    defer b.deinit();
    var t = try connectAgents(&a, &b, try IpAddress.parse("10.0.0.1", 1000), try IpAddress.parse("10.0.0.2", 2000), 0);
    defer t.deinit();

    _ = drain(&t.a_out);
    _ = drain(&t.b_out);
    a.restart();
    try testing.expect(a.previousUfrag() != null);
    t.now += 10 * std.time.ns_per_s;
    try b.sendConsent(t.now, &t.b_out);
    try testing.expectEqual(@as(usize, 1), try deliverFrom(t.now, &t.b_out, t.b_address, &a, &t.a_out));
    try testing.expectEqual(@as(usize, 1), try deliverFrom(t.now, &t.a_out, t.a_address, &b, &t.b_out));
    try testing.expectEqual(t.now, b.last_response);

    try a.handleTimeout(a.consent_at, &t.a_out);
    try testing.expect(a.timeout().? > a.consent_at - 1);
    try testing.expectEqual(State.connected, a.state);
}

test "peer-reflexive candidates from requests are capped" {
    var seed = std.Random.DefaultPrng.init(9);
    var a = Agent.init(testing.allocator, seed.random(), .{}, .controlling);
    defer a.deinit();
    var b = Agent.init(testing.allocator, seed.random(), .{}, .controlled);
    defer b.deinit();
    try a.addHost(net.host_ip4, try IpAddress.parse("10.0.0.1", 1000));
    try b.addHost(net.host_ip4, try IpAddress.parse("10.0.0.2", 2000));
    try a.setRemoteCredentials(b.localUfrag(), b.localPwd());
    try b.setRemoteCredentials(a.localUfrag(), a.localPwd());

    var a_out: net.Outbox = .init(64);
    defer a_out.deinit(testing.allocator);
    var b_out: net.Outbox = .init(64);
    defer b_out.deinit(testing.allocator);
    for (0..20) |i| {
        var transaction: stun.TransactionId = undefined;
        seed.random().bytes(&transaction);
        try a.writeCheck(0, try IpAddress.parse("10.0.0.2", 2000), &transaction, b.localUfrag(), false, &a_out);
        _ = try deliverFrom(0, &a_out, try IpAddress.parse("192.0.2.1", @intCast(3000 + i)), &b, &b_out);
    }
    try testing.expectEqual(@as(usize, max_peer_reflexive), b.remote.items.len);
    try testing.expect(drain(&b_out) <= 20 + max_peer_reflexive);
}

test "checks that arrive before the answer are kept" {
    var seed = std.Random.DefaultPrng.init(10);
    var a = Agent.init(testing.allocator, seed.random(), .{}, .controlling);
    defer a.deinit();
    var b = Agent.init(testing.allocator, seed.random(), .{}, .controlled);
    defer b.deinit();
    const a_address = try IpAddress.parse("10.0.0.1", 1000);
    try a.addHost(net.host_ip4, a_address);
    try b.addHost(net.host_ip4, try IpAddress.parse("10.0.0.2", 2000));
    try a.setRemoteCredentials(b.localUfrag(), b.localPwd());

    var a_out: net.Outbox = .init(64);
    defer a_out.deinit(testing.allocator);
    var b_out: net.Outbox = .init(64);
    defer b_out.deinit(testing.allocator);
    var transaction: stun.TransactionId = undefined;
    seed.random().bytes(&transaction);
    try a.writeCheck(0, try IpAddress.parse("10.0.0.2", 2000), &transaction, b.localUfrag(), false, &a_out);
    _ = try deliverFrom(0, &a_out, a_address, &b, &b_out);
    try testing.expectEqual(@as(usize, 1), b.pairs.items.len);

    try b.setRemoteCredentials(a.localUfrag(), a.localPwd());
    try testing.expectEqual(@as(usize, 1), b.pairs.items.len);
    try testing.expect(b.remote.items[0].address.eql(&a_address));
    try testing.expectEqual(State.checking, b.state);
}

test "a lite agent keeps its first selected address" {
    var seed = std.Random.DefaultPrng.init(11);
    var a = Agent.init(testing.allocator, seed.random(), .{}, .controlling);
    defer a.deinit();
    var b = Agent.init(testing.allocator, seed.random(), .{ .lite = true }, .controlled);
    defer b.deinit();
    var t = try connectAgents(&a, &b, try IpAddress.parse("10.0.0.1", 1000), try IpAddress.parse("10.0.0.2", 2000), 0);
    defer t.deinit();
    try testing.expect(b.selectedPath().?.remote.eql(&t.a_address));

    var transaction: stun.TransactionId = undefined;
    seed.random().bytes(&transaction);
    try a.writeCheck(0, t.b_address, &transaction, b.localUfrag(), true, &t.a_out);
    _ = try deliverFrom(t.now, &t.a_out, try IpAddress.parse("192.0.2.1", 4000), &b, &t.b_out);
    try testing.expect(b.selectedPath().?.remote.eql(&t.a_address));
}

test "a restart retried before the answer keeps the credentials the remote knows" {
    var seed = std.Random.DefaultPrng.init(12);
    var a = Agent.init(testing.allocator, seed.random(), .{}, .controlling);
    defer a.deinit();
    const original = a.local_ufrag;
    a.restart();
    a.restart();
    try testing.expectEqualStrings(original.slice(), a.previousUfrag().?);
}

test "a lite agent follows one nomination after an ICE restart" {
    var seed = std.Random.DefaultPrng.init(13);
    var a = Agent.init(testing.allocator, seed.random(), .{}, .controlling);
    defer a.deinit();
    var b = Agent.init(testing.allocator, seed.random(), .{ .lite = true }, .controlled);
    defer b.deinit();
    var t = try connectAgents(&a, &b, try IpAddress.parse("10.0.0.1", 1000), try IpAddress.parse("10.0.0.2", 2000), 0);
    defer t.deinit();
    _ = drain(&t.a_out);
    _ = drain(&t.b_out);

    a.restart();
    try a.setRemoteCredentials(b.localUfrag(), b.localPwd());
    b.restart();
    try b.setRemoteCredentials(a.localUfrag(), a.localPwd());
    try a.setRemoteCredentials(b.localUfrag(), b.localPwd());
    const moved = try IpAddress.parse("10.0.0.9", 1000);
    for ([_]IpAddress{ moved, try IpAddress.parse("192.0.2.1", 4000) }) |from| {
        var transaction: stun.TransactionId = undefined;
        seed.random().bytes(&transaction);
        try a.writeCheck(0, t.b_address, &transaction, b.localUfrag(), true, &t.a_out);
        _ = try deliverFrom(t.now, &t.a_out, from, &b, &t.b_out);
    }
    try testing.expect(b.selectedPath().?.remote.eql(&moved));
}
