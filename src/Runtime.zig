//! Drives many peers over one shared UDP socket on a single thread.
//!
//! Inbound datagrams are routed by remote address, or by the ICE username of
//! a first STUN request. Timers sit in one heap, so idle peers cost nothing
//! per iteration; only peers with new work are flushed.
//!
//! Address routing needs every remote address to belong to one peer. A server
//! talking to many clients gets that for free. Peers that may share a remote
//! address with another peer, such as several outbound connections to the
//! same server, should use `dedicated_socket`. Peers that use TURN get one
//! socket per allocation, since TURN identifies allocations by the client's
//! address.
//!
//! Threading: a runtime and its peers belong to the thread that calls `poll`.
//! Only `wake` may be called from other threads. For more cores, run one
//! runtime per thread.
//!
//! Typical loop:
//!
//!     while (running) {
//!         try runtime.poll(null);
//!         while (runtime.pollEvent()) |e| handle(e);
//!     }

const Runtime = @This();

const std = @import("std");
const Peer = @import("Peer.zig");
const net = @import("net.zig");
const stun = @import("stun.zig");
const udp = @import("udp.zig");
const Io = std.Io;
const IpAddress = net.IpAddress;
const Allocator = std.mem.Allocator;

pub const Config = struct {
    /// Use `::` for one dual-stack socket that serves IPv4 and IPv6.
    bind: IpAddress = .{ .ip4 = .unspecified(0) },
    /// Advertised host addresses; their ports are replaced by the bound port.
    /// When empty, the bind address is used, or loopback if it is unspecified.
    host_addresses: []const IpAddress = &.{},
    /// Asked once at startup for the socket's public address, which every
    /// peer then advertises as its server-reflexive candidate.
    stun_servers: []const IpAddress = &.{},
    max_peers: u32 = 10_000,
};

pub const Handle = packed struct(u64) {
    index: u32,
    generation: u32,
};

pub const Event = struct {
    peer: Handle,
    /// Message data is borrowed until the next `pollEvent`.
    event: Peer.Event,
};

const batch_size = 32;
const max_routes_per_peer = 32;
/// Outstanding binding requests remembered across all peers; older ones are
/// forgotten, which only costs a retransmission.
const max_transactions = 16384;
const max_relays_per_peer = 4;

const Endpoint = struct {
    socket: udp.Socket,
    /// Slot owning this relay socket; null for the shared socket.
    owner: ?u32,
    id: net.Socket,
    incoming: [batch_size]udp.Incoming = undefined,
    data: [batch_size * net.max_datagram]u8 = undefined,
};

const RouteKey = struct {
    bytes: [16]u8,
    port: u16,
    ip6: bool,

    fn of(address: IpAddress) RouteKey {
        var key: RouteKey = .{ .bytes = @splat(0), .port = address.getPort(), .ip6 = address == .ip6 };
        switch (address) {
            .ip4 => |ip| key.bytes[0..4].* = ip.bytes,
            .ip6 => |ip| key.bytes = ip.bytes,
        }
        return key;
    }
};

const Slot = struct {
    peer: ?*Peer = null,
    generation: u32 = 0,
    timer_at: ?u64 = null,
    has_events: bool = false,
    ufrag: [8]u8 = undefined,
    routes: std.ArrayList(RouteKey) = .empty,
    dedicated: ?*Endpoint = null,
    relays: [max_relays_per_peer]?*Endpoint = @splat(null),
};

pub const PeerOptions = struct {
    /// Gives the peer its own socket instead of the shared one.
    dedicated_socket: bool = false,
};

const Timer = struct {
    at: u64,
    index: u32,
    generation: u32,

    fn order(_: void, a: Timer, b: Timer) std.math.Order {
        return std.math.order(a.at, b.at);
    }
};

allocator: Allocator,
io: Io,
config: Config,
shared: *Endpoint,
dual_stack: bool,
host_addresses: std.ArrayList(IpAddress) = .empty,
reflexive: ?IpAddress = null,

slots: std.ArrayList(Slot) = .empty,
free: std.ArrayList(u32) = .empty,
live: u32 = 0,
routes: std.AutoHashMapUnmanaged(RouteKey, u32) = .empty,
ufrags: std.AutoHashMapUnmanaged([8]u8, u32) = .empty,
/// Binding requests sent on the shared socket, so their responses reach the
/// right peer before the address is a verified route.
transactions: std.AutoHashMapUnmanaged(stun.TransactionId, u32) = .empty,
transaction_order: std.Deque(stun.TransactionId) = .empty,
/// Dedicated and relay sockets, waited on alongside the shared one.
extra: std.ArrayList(*Endpoint) = .empty,
ready: std.ArrayList(bool) = .empty,
wait_sockets: std.ArrayList(*udp.Socket) = .empty,
timers: std.PriorityQueue(Timer, void, Timer.order) = .empty,

dirty: std.ArrayList(u32) = .empty,
flushing: std.ArrayList(u32) = .empty,
eventful: std.ArrayList(u32) = .empty,
event_cursor: usize = 0,

outgoing_endpoint: ?*Endpoint = null,
outgoing: [batch_size]udp.Outgoing = undefined,
outgoing_data: [batch_size][net.max_datagram]u8 = undefined,
outgoing_count: usize = 0,

pub fn init(rt: *Runtime, allocator: Allocator, io: Io, config: Config) !void {
    const dual_stack = config.bind == .ip6;
    const shared = try allocator.create(Endpoint);
    errdefer allocator.destroy(shared);
    shared.* = .{
        .socket = try .open(io, config.bind, dual_stack),
        .owner = null,
        .id = if (dual_stack) net.host_ip6 else net.host_ip4,
    };
    errdefer shared.socket.close(io);

    rt.* = .{ .allocator = allocator, .io = io, .config = config, .shared = shared, .dual_stack = dual_stack };
    errdefer rt.host_addresses.deinit(allocator);

    const port = rt.localAddress().getPort();
    for (config.host_addresses) |address| {
        var a = address;
        a.setPort(port);
        try rt.host_addresses.append(allocator, a);
    }
    if (rt.host_addresses.items.len == 0) {
        var a = config.bind;
        if (isUnspecified(a)) a = if (a == .ip6) .{ .ip6 = .loopback(0) } else .{ .ip4 = .loopback(0) };
        a.setPort(port);
        try rt.host_addresses.append(allocator, a);
    }
    if (config.stun_servers.len > 0) rt.reflexive = rt.discoverReflexive() catch null;
}

pub fn deinit(rt: *Runtime) void {
    for (rt.slots.items) |*slot| {
        if (slot.peer) |p| p.destroy();
        slot.routes.deinit(rt.allocator);
    }
    for (rt.extra.items) |endpoint| {
        endpoint.socket.close(rt.io);
        rt.allocator.destroy(endpoint);
    }
    rt.extra.deinit(rt.allocator);
    rt.ready.deinit(rt.allocator);
    rt.wait_sockets.deinit(rt.allocator);
    rt.shared.socket.close(rt.io);
    rt.allocator.destroy(rt.shared);
    rt.slots.deinit(rt.allocator);
    rt.free.deinit(rt.allocator);
    rt.routes.deinit(rt.allocator);
    rt.ufrags.deinit(rt.allocator);
    rt.transactions.deinit(rt.allocator);
    rt.transaction_order.deinit(rt.allocator);
    rt.timers.deinit(rt.allocator);
    rt.dirty.deinit(rt.allocator);
    rt.flushing.deinit(rt.allocator);
    rt.eventful.deinit(rt.allocator);
    rt.host_addresses.deinit(rt.allocator);
}

fn isUnspecified(address: IpAddress) bool {
    return switch (address) {
        .ip4 => |ip| std.mem.allEqual(u8, &ip.bytes, 0),
        .ip6 => |ip| std.mem.allEqual(u8, &ip.bytes, 0),
    };
}

/// The bound address of the shared socket.
pub fn localAddress(rt: *const Runtime) IpAddress {
    return rt.fromWire(rt.shared.socket.local);
}

pub fn reflexiveAddress(rt: *const Runtime) ?IpAddress {
    return rt.reflexive;
}

/// Monotonic time in the clock the peers run on.
pub fn now(rt: *const Runtime) u64 {
    return @intCast(Io.Timestamp.now(rt.io, .awake).nanoseconds);
}

fn discoverReflexive(rt: *Runtime) !IpAddress {
    var request: [64]u8 = undefined;
    var transaction: stun.TransactionId = undefined;
    try rt.io.randomSecure(&transaction);
    var b = try stun.Builder.init(&request, .binding, .request, &transaction);
    try b.addFingerprint();
    const message = b.finish();

    for (0..3) |_| {
        for (rt.config.stun_servers) |server| rt.shared.socket.send(rt.io, &.{.{ .to = rt.toWire(server), .data = message }});
        const deadline = rt.now() + 500 * std.time.ns_per_ms;
        while (rt.now() < deadline) {
            const count = try rt.shared.socket.receive(rt.io, deadline - rt.now(), &rt.shared.incoming, &rt.shared.data);
            for (rt.shared.incoming[0..count]) |in| {
                const m = stun.parse(in.data) catch continue;
                if (m.class != .success or !std.mem.eql(u8, &m.transaction_id, &transaction)) continue;
                return rt.fromWire(m.xor_mapped_address orelse m.mapped_address orelse continue);
            }
        }
    }
    return error.NoReflexiveAddress;
}

fn toWire(rt: *const Runtime, address: IpAddress) IpAddress {
    if (!rt.dual_stack) return address;
    return switch (address) {
        .ip4 => |ip| .{ .ip6 = .fromIp4(ip) },
        .ip6 => address,
    };
}

fn fromWire(rt: *const Runtime, address: IpAddress) IpAddress {
    if (!rt.dual_stack or address != .ip6) return address;
    if (Io.net.Ip4Address.fromIp6(address.ip6)) |ip4| return .{ .ip4 = ip4 };
    return address;
}

/// Creates a peer bound to the shared socket. `config.seed` is replaced
/// with fresh secure randomness.
pub fn createPeer(rt: *Runtime, config: Peer.Config, options: PeerOptions) !Handle {
    if (rt.live >= rt.config.max_peers) return error.TooManyPeers;
    var peer_config = config;
    try rt.io.randomSecure(&peer_config.seed);

    const p = try Peer.create(rt.allocator, peer_config);
    errdefer p.destroy();

    var dedicated: ?*Endpoint = null;
    errdefer if (dedicated) |e| rt.removeEndpoint(e);
    if (options.dedicated_socket) {
        var bind = rt.config.bind;
        bind.setPort(0);
        dedicated = try rt.addEndpoint(bind, rt.dual_stack, 0, rt.shared.id);
    }
    const port = (if (dedicated) |e| e.socket.local else rt.shared.socket.local).getPort();
    for (rt.host_addresses.items) |host| {
        if (host == .ip6 and !rt.dual_stack) continue;
        var address = host;
        address.setPort(port);
        try p.addHostCandidate(if (address == .ip6) net.host_ip6 else net.host_ip4, address);
    }
    // The public mapping learned for the shared socket says nothing about a dedicated one.
    if (dedicated == null) {
        if (rt.reflexive) |mapped| try p.addReflexiveCandidate(if (mapped == .ip6) net.host_ip6 else net.host_ip4, mapped);
    }

    try rt.slots.ensureUnusedCapacity(rt.allocator, 1);
    try rt.ufrags.ensureUnusedCapacity(rt.allocator, 1);
    try rt.dirty.ensureUnusedCapacity(rt.allocator, 1);
    const index = rt.free.pop() orelse blk: {
        rt.slots.appendAssumeCapacity(.{});
        break :blk @as(u32, @intCast(rt.slots.items.len - 1));
    };
    const slot = &rt.slots.items[index];
    slot.peer = p;
    slot.dedicated = dedicated;
    if (dedicated) |e| e.owner = index;
    slot.ufrag = p.agent.localUfrag()[0..8].*;
    rt.ufrags.putAssumeCapacity(slot.ufrag, index);
    p.user = index;
    p.notify = .{ .context = rt, .call = onDirty };
    rt.live += 1;
    return .{ .index = index, .generation = slot.generation };
}

fn onDirty(context: *anyopaque, p: *Peer) void {
    const rt: *Runtime = @ptrCast(@alignCast(context));
    rt.dirty.append(rt.allocator, @intCast(p.user)) catch {
        // Without room to queue it, the peer is picked up by its next timer instead.
        p.clearDirty();
    };
}

pub fn peer(rt: *Runtime, handle: Handle) ?*Peer {
    if (handle.index >= rt.slots.items.len) return null;
    const slot = &rt.slots.items[handle.index];
    if (slot.generation != handle.generation) return null;
    return slot.peer;
}

/// Frees the peer at once. Call `Peer.close` and wait for its `closed`
/// event first to let the remote know.
pub fn destroyPeer(rt: *Runtime, handle: Handle) void {
    const p = rt.peer(handle) orelse return;
    const slot = &rt.slots.items[handle.index];
    for (slot.routes.items) |key| {
        if (rt.routes.get(key) == handle.index) _ = rt.routes.remove(key);
    }
    slot.routes.clearAndFree(rt.allocator);
    if (rt.ufrags.get(slot.ufrag) == handle.index) _ = rt.ufrags.remove(slot.ufrag);
    for (&slot.relays) |*relay| {
        if (relay.*) |endpoint| rt.removeEndpoint(endpoint);
        relay.* = null;
    }
    if (slot.dedicated) |endpoint| rt.removeEndpoint(endpoint);
    slot.dedicated = null;
    p.destroy();
    slot.peer = null;
    slot.timer_at = null;
    slot.has_events = false;
    slot.generation +%= 1;
    rt.free.append(rt.allocator, handle.index) catch {};
    rt.live -= 1;
}

/// Wakes a `poll` blocked in another thread. Thread-safe.
pub fn wake(rt: *Runtime) void {
    var self = rt.shared.socket.local;
    if (isUnspecified(self)) {
        const port = self.getPort();
        self = if (self == .ip6) .{ .ip6 = .loopback(port) } else .{ .ip4 = .loopback(port) };
    }
    rt.shared.socket.send(rt.io, &.{.{ .to = self, .data = &.{0xFF} }});
}

/// Sends pending output, waits up to `timeout_ns` (or until the next timer)
/// for datagrams, processes them and any due timers, and sends the results.
pub fn poll(rt: *Runtime, timeout_ns: ?u64) !void {
    try rt.flush();

    var current = rt.now();
    var deadline: ?u64 = if (timeout_ns) |t| current + t else null;
    if (rt.nextTimer()) |at| deadline = if (deadline) |d| @min(d, at) else at;

    const wait: ?u64 = if (deadline) |d| d -| current else null;
    if (rt.extra.items.len == 0) {
        try rt.receiveFrom(rt.shared, wait);
    } else {
        const sockets = &rt.wait_sockets;
        sockets.clearRetainingCapacity();
        try sockets.ensureTotalCapacity(rt.allocator, 1 + rt.extra.items.len);
        sockets.appendAssumeCapacity(&rt.shared.socket);
        for (rt.extra.items) |e| sockets.appendAssumeCapacity(&e.socket);
        try rt.ready.resize(rt.allocator, sockets.items.len);
        if (udp.wait(sockets.items, wait, rt.ready.items)) {
            if (rt.ready.items[0]) try rt.receiveFrom(rt.shared, 0);
            // Routing never removes endpoints, so `extra` still lines up with `sockets`.
            for (rt.extra.items, rt.ready.items[1..]) |endpoint, ready| {
                if (ready) try rt.receiveFrom(endpoint, 0);
            }
        }
    }

    current = rt.now();
    rt.fireTimers(current);
    try rt.flush();
}

fn nextTimer(rt: *Runtime) ?u64 {
    while (rt.timers.peek()) |t| {
        if (rt.timerValid(t)) return t.at;
        _ = rt.timers.pop();
    }
    return null;
}

fn timerValid(rt: *const Runtime, t: Timer) bool {
    const slot = &rt.slots.items[t.index];
    return slot.generation == t.generation and slot.peer != null and slot.timer_at == t.at;
}

fn receiveFrom(rt: *Runtime, e: *Endpoint, wait_ns: ?u64) !void {
    const count = try e.socket.receive(rt.io, wait_ns, &e.incoming, &e.data);
    const current = rt.now();
    for (e.incoming[0..count]) |in| rt.route(current, e, in.from, in.data);
}

fn route(rt: *Runtime, current: u64, e: *Endpoint, wire_from: IpAddress, data: []const u8) void {
    if (data.len == 0) return;
    if (e.owner) |index| {
        const p = rt.slots.items[index].peer orelse return;
        if (e.id >= net.first_relay) {
            p.handleReceive(current, e.id, wire_from, data);
        } else {
            const from = rt.fromWire(wire_from);
            p.handleReceive(current, if (from == .ip6) net.host_ip6 else net.host_ip4, from, data);
        }
        p.markDirty();
        return;
    }

    const from = rt.fromWire(wire_from);
    const socket = if (from == .ip6) net.host_ip6 else net.host_ip4;
    // STUN never relies on address routes: requests name our ufrag and
    // responses carry a transaction ID we chose, neither of which a spoofed
    // source address can fake.
    const index = if (stun.isStun(data)) blk: {
        const m = stun.parse(data) catch return;
        if (m.class == .request) {
            const username = m.username orelse return;
            if (username.len < 9 or username[8] != ':') return;
            break :blk rt.ufrags.get(username[0..8].*) orelse return;
        }
        if (rt.transactions.fetchRemove(m.transaction_id)) |entry| break :blk entry.value;
        break :blk rt.routes.get(.of(from)) orelse return;
    } else rt.routes.get(.of(from)) orelse return;

    const p = rt.slots.items[index].peer orelse return;
    p.handleReceive(current, socket, from, data);
    // Only a return path the peer verified with its own check may own a route.
    if (p.agent.isVerified(socket, null, from)) rt.addRoute(index, from);
    p.markDirty();
}

fn rememberTransaction(rt: *Runtime, index: u32, data: []const u8) void {
    if (data.len < stun.header_len or !stun.isStun(data) or data[0] != 0 or data[1] != 1) return;
    const id = data[8..20].*;
    if (rt.transaction_order.len >= max_transactions) {
        const oldest = rt.transaction_order.popFront().?;
        _ = rt.transactions.remove(oldest);
    }
    rt.transactions.put(rt.allocator, id, index) catch return;
    rt.transaction_order.pushBack(rt.allocator, id) catch {
        _ = rt.transactions.remove(id);
    };
}

/// Re-registers a peer whose ICE restart changed its local ufrag.
fn trackUfrag(rt: *Runtime, index: u32, p: *Peer) void {
    const slot = &rt.slots.items[index];
    const current = p.agent.localUfrag()[0..8].*;
    if (std.mem.eql(u8, &slot.ufrag, &current)) return;
    rt.ufrags.put(rt.allocator, current, index) catch return;
    if (rt.ufrags.get(slot.ufrag) == index) _ = rt.ufrags.remove(slot.ufrag);
    slot.ufrag = current;
}

fn addRoute(rt: *Runtime, index: u32, address: IpAddress) void {
    const key: RouteKey = .of(address);
    const slot = &rt.slots.items[index];
    const entry = rt.routes.getOrPut(rt.allocator, key) catch return;
    if (entry.found_existing) {
        const owner = entry.value_ptr.*;
        if (owner == index) return;
        // A live connection keeps its address; one that has ended gives it up.
        if (rt.slots.items[owner].peer) |other| switch (other.getState()) {
            .closed, .failed => {},
            else => return,
        };
    }
    if (slot.routes.items.len >= max_routes_per_peer) {
        if (!entry.found_existing) _ = rt.routes.remove(key);
        return;
    }
    slot.routes.append(rt.allocator, key) catch {
        if (!entry.found_existing) _ = rt.routes.remove(key);
        return;
    };
    entry.value_ptr.* = index;
}

fn fireTimers(rt: *Runtime, current: u64) void {
    while (rt.timers.peek()) |t| {
        if (t.at > current) break;
        _ = rt.timers.pop();
        if (!rt.timerValid(t)) continue;
        const slot = &rt.slots.items[t.index];
        slot.timer_at = null;
        const p = slot.peer.?;
        p.handleTimeout(current);
        p.markDirty();
    }
}

fn flush(rt: *Runtime) !void {
    const current = rt.now();
    while (rt.dirty.items.len > 0) {
        std.mem.swap(std.ArrayList(u32), &rt.dirty, &rt.flushing);
        defer rt.flushing.clearRetainingCapacity();
        for (rt.flushing.items) |index| {
            const slot = &rt.slots.items[index];
            const p = slot.peer orelse continue;
            p.clearDirty();
            rt.trackUfrag(index, p);
            rt.drainTransmits(current, index, p);
            rt.schedule(index, p);
            if (!slot.has_events) {
                slot.has_events = true;
                try rt.eventful.append(rt.allocator, index);
            }
        }
    }
    rt.sendOutgoing();
}

fn drainTransmits(rt: *Runtime, current: u64, index: u32, p: *Peer) void {
    while (true) {
        if (rt.outgoing_count == batch_size) rt.sendOutgoing();
        const buffer = &rt.outgoing_data[rt.outgoing_count];
        const t = p.pollTransmit(current, buffer) orelse return;
        const endpoint = if (t.socket >= net.first_relay)
            rt.relayEndpoint(index, t.socket, t.to) catch continue
        else
            rt.slots.items[index].dedicated orelse rt.shared;
        if (rt.outgoing_count > 0 and endpoint != rt.outgoing_endpoint) {
            // A batch goes out through one socket; move this datagram into the next one.
            rt.sendOutgoing();
            @memcpy(rt.outgoing_data[0][0..t.data.len], t.data);
            rt.queueOutgoing(endpoint, t.to, rt.outgoing_data[0][0..t.data.len]);
        } else {
            rt.queueOutgoing(endpoint, t.to, t.data);
        }
        if (endpoint == rt.shared) rt.rememberTransaction(index, t.data);
    }
}

fn queueOutgoing(rt: *Runtime, endpoint: *Endpoint, to: IpAddress, data: []const u8) void {
    rt.outgoing_endpoint = endpoint;
    const relayed = endpoint.id >= net.first_relay;
    rt.outgoing[rt.outgoing_count] = .{ .to = if (relayed) to else rt.toWire(to), .data = data };
    rt.outgoing_count += 1;
}

fn relayEndpoint(rt: *Runtime, index: u32, socket: net.Socket, server: IpAddress) !*Endpoint {
    const slot = &rt.slots.items[index];
    const which = socket - net.first_relay;
    if (which >= max_relays_per_peer) return error.TooManyRelays;
    if (slot.relays[which]) |endpoint| return endpoint;

    const any: IpAddress = if (server == .ip6) .{ .ip6 = .unspecified(0) } else .{ .ip4 = .unspecified(0) };
    const endpoint = try rt.addEndpoint(any, false, index, socket);
    slot.relays[which] = endpoint;
    return endpoint;
}

fn addEndpoint(rt: *Runtime, bind: IpAddress, dual_stack: bool, owner: u32, id: net.Socket) !*Endpoint {
    try rt.extra.ensureUnusedCapacity(rt.allocator, 1);
    const endpoint = try rt.allocator.create(Endpoint);
    errdefer rt.allocator.destroy(endpoint);
    endpoint.* = .{ .socket = try .open(rt.io, bind, dual_stack), .owner = owner, .id = id };
    rt.extra.appendAssumeCapacity(endpoint);
    return endpoint;
}

fn removeEndpoint(rt: *Runtime, endpoint: *Endpoint) void {
    if (rt.outgoing_endpoint == endpoint) rt.sendOutgoing();
    for (rt.extra.items, 0..) |e, i| if (e == endpoint) {
        _ = rt.extra.orderedRemove(i);
        break;
    };
    endpoint.socket.close(rt.io);
    rt.allocator.destroy(endpoint);
}

fn sendOutgoing(rt: *Runtime) void {
    const endpoint = rt.outgoing_endpoint orelse return;
    endpoint.socket.send(rt.io, rt.outgoing[0..rt.outgoing_count]);
    rt.outgoing_count = 0;
    rt.outgoing_endpoint = null;
}

fn schedule(rt: *Runtime, index: u32, p: *Peer) void {
    const slot = &rt.slots.items[index];
    const at = p.timeout() orelse {
        slot.timer_at = null;
        return;
    };
    if (slot.timer_at == at) return;
    rt.timers.push(rt.allocator, .{ .at = at, .index = index, .generation = slot.generation }) catch return;
    slot.timer_at = at;
}

pub fn pollEvent(rt: *Runtime) ?Event {
    while (rt.event_cursor < rt.eventful.items.len) {
        const index = rt.eventful.items[rt.event_cursor];
        const slot = &rt.slots.items[index];
        if (slot.peer) |p| {
            if (p.pollEvent()) |event| return .{ .peer = .{ .index = index, .generation = slot.generation }, .event = event };
        }
        slot.has_events = false;
        rt.event_cursor += 1;
    }
    rt.eventful.clearRetainingCapacity();
    rt.event_cursor = 0;
    return null;
}
