//! Drives many peers over one shared UDP socket on a single thread.
//!
//! Inbound datagrams are routed by remote address, or by the ICE username or
//! transaction ID of a STUN message. Timers sit in one heap and only peers
//! with new work are flushed, so idle peers cost nothing per iteration.
//!
//! Address routing needs every remote address to belong to one peer. Peers
//! that may share a remote address with another, such as several outbound
//! connections to one server, should use `dedicated_socket`. Each TURN
//! allocation gets its own socket, since TURN identifies it by our address.
//!
//! Threading: a runtime and its peers belong to the thread that calls `poll`.
//! Other threads use `post` and `wake`, or a `Connection` from `attach`.
//!
//! `initShards` runs one runtime per thread on a shared port (Linux). The
//! kernel steers each STUN message to the shard it names, and a peer whose
//! path is verified gets a socket connected to the remote, so the rest of its
//! traffic goes straight to its shard.
//!
//!     while (running) {
//!         try runtime.poll(null);
//!         while (runtime.pollEvent()) |e| handle(e);
//!     }

const Runtime = @This();

const std = @import("std");
const builtin = @import("builtin");
const Peer = @import("Peer.zig");
const Connection = @import("Connection.zig");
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
    shard: ?Shard = null,
};

pub const Shard = struct {
    index: u8,
    count: u8,

    /// The steering program addresses shards by one ufrag character.
    pub const max = 26;
};

pub const Handle = packed struct(u64) {
    index: u32,
    generation: u32,
};

pub const Event = struct {
    context: ?*anyopaque = null,
    peer: Handle,
    /// Message data is borrowed until the next `pollEvent` or `poll`.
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
    /// Slot owning this dedicated, relay, or connected socket; null for the shared socket.
    owner: ?u32,
    id: net.Socket,
    /// For a connected socket, the remote it is connected to, in wire form.
    remote: ?IpAddress = null,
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
    context: ?*anyopaque = null,
    peer: ?*Peer = null,
    generation: u32 = 0,
    timer_at: ?u64 = null,
    // The work lists hold slot indices. Membership survives peer reuse
    // until the corresponding index is consumed.
    in_dirty: bool = false,
    has_events: bool = false,
    ufrag: [8]u8 = undefined,
    /// Still routed while the peer answers its pre-restart credentials.
    previous_ufrag: ?[8]u8 = null,
    routes: std.ArrayList(RouteKey) = .empty,
    claim: ?struct { owner: Handle, started: u64, next: u64, checks: u8 = 0 } = null,
    dedicated: ?*Endpoint = null,
    relays: [max_relays_per_peer]?*Endpoint = @splat(null),
    /// Sharded runtimes only: bound to the shared port and connected to the
    /// selected remote.
    connected: ?*Endpoint = null,
    /// A remote a connected socket could not be opened for; not retried.
    unconnectable: ?IpAddress = null,
    connection: ?*Connection = null,
};

/// Work for the runtime's thread, posted from any thread. The poster owns
/// the memory and keeps it alive until `run` is called; from then on it is
/// the poster's again, and `run` may free or reuse it.
pub const Task = struct {
    run: *const fn (task: *Task, rt: *Runtime) void,
    next: ?*Task = null,
};

pub const PeerOptions = struct {
    /// Returned verbatim on events for this handle.
    context: ?*anyopaque = null,
    dedicated_socket: bool = false,
    /// Inclusive UDP port range for dedicated sockets, or zero for ephemeral.
    port_range_begin: u16 = 0,
    port_range_end: u16 = 0,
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
transactions: std.AutoHashMapUnmanaged(stun.TransactionId, Handle) = .empty,
transaction_order: std.Deque(stun.TransactionId) = .empty,
poller: udp.Poller,
timers: std.PriorityQueue(Timer, void, Timer.order) = .empty,

dirty: std.ArrayList(u32) = .empty,
flushing: std.ArrayList(u32) = .empty,
eventful: std.ArrayList(u32) = .empty,
event_cursor: usize = 0,
/// Set when a peer could not be queued for lack of memory; the next flush
/// or event poll then scans every slot instead, so no peer is forgotten.
dirty_overflow: bool = false,
events_overflow: bool = false,
/// A timer could not be pushed for lack of memory; every peer is
/// rescheduled at the next poll, which wakes up soon to do it.
timer_retry: bool = false,
/// Tasks posted from other threads, newest first.
inbox: std.atomic.Value(?*Task) = .init(null),

outgoing_endpoint: ?*Endpoint = null,
outgoing: [batch_size]udp.Outgoing = undefined,
outgoing_data: [batch_size][net.max_datagram]u8 = undefined,
/// One receive batch for every endpoint: a batch is routed before the next
/// is read, so endpoints need no buffers of their own.
incoming: [batch_size]udp.Incoming = undefined,
incoming_data: [batch_size * net.max_datagram]u8 = undefined,
outgoing_count: usize = 0,

pub fn init(rt: *Runtime, allocator: Allocator, io: Io, config: Config) !void {
    const dual_stack = config.bind == .ip6;
    if (config.shard) |shard| {
        if (shard.count == 0 or shard.count > Shard.max or shard.index >= shard.count) return error.InvalidShard;
    }
    const shared = try allocator.create(Endpoint);
    errdefer allocator.destroy(shared);
    shared.* = .{
        .socket = try .open(io, config.bind, .{ .dual_stack = dual_stack, .reuse_port = config.shard != null, .receive_buffer = 16 << 20 }),
        .owner = null,
        .id = if (dual_stack) net.host_ip6 else net.host_ip4,
    };
    errdefer shared.socket.close(io);
    var poller: udp.Poller = try .init(allocator);
    errdefer poller.deinit();
    try poller.add(&shared.socket, @intFromPtr(shared));

    rt.* = .{ .allocator = allocator, .io = io, .config = config, .shared = shared, .dual_stack = dual_stack, .poller = poller };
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

/// Initializes `shards.len` runtimes that share one UDP port, one for each
/// thread that will poll them. Linux only. All of them must be initialized,
/// as this does, before any is polled: the kernel numbers the sockets of a
/// reuseport group by when they join, and the steering relies on it.
pub fn initShards(shards: []Runtime, allocator: Allocator, io: Io, config: Config) !void {
    if (builtin.os.tag != .linux) return error.Unsupported;
    if (shards.len == 0 or shards.len > Shard.max) return error.InvalidShard;
    var done: usize = 0;
    errdefer for (shards[0..done]) |*rt| rt.deinit();
    for (shards, 0..) |*rt, i| {
        var shard_config = config;
        shard_config.shard = .{ .index = @intCast(i), .count = @intCast(shards.len) };
        if (i > 0) shard_config.bind.setPort(shards[0].shared.socket.local.getPort());
        try rt.init(allocator, io, shard_config);
        done += 1;
        // Steering from the start lets each shard's own STUN discovery come
        // back to it; indices not bound yet fall back to the kernel's hash.
        if (builtin.os.tag == .linux and i == 0) try rt.shared.socket.steer(@intCast(shards.len));
    }
}

/// Runs tasks still pending, so no poster waits forever, then frees
/// everything. Nothing may be posted once this has started.
pub fn deinit(rt: *Runtime) void {
    for (rt.slots.items) |*slot| {
        if (slot.connection) |c| c.detach();
        slot.connection = null;
    }
    rt.runTasks();
    for (rt.slots.items) |*slot| {
        if (slot.peer) |p| p.destroy();
        slot.routes.deinit(rt.allocator);
        rt.releaseEndpoints(slot);
    }
    rt.shared.socket.close(rt.io);
    rt.allocator.destroy(rt.shared);
    rt.poller.deinit();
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
    if (rt.config.shard) |shard| transaction[0] = shard.index;
    var b = try stun.Builder.init(&request, .binding, .request, &transaction);
    try b.addFingerprint();
    const message = b.finish();

    for (0..3) |_| {
        for (rt.config.stun_servers) |server| rt.shared.socket.send(rt.io, &.{.{ .to = rt.toWire(server), .data = message }});
        const deadline = rt.now() + 500 * std.time.ns_per_ms;
        while (rt.now() < deadline) {
            const count = try rt.shared.socket.receive(rt.io, deadline -| rt.now(), &rt.incoming, &rt.incoming_data);
            for (rt.incoming[0..count]) |in| {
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

/// Replaces `config.seed` with fresh secure randomness.
pub fn createPeer(rt: *Runtime, config: Peer.Config, options: PeerOptions) !Handle {
    if (rt.live >= rt.config.max_peers) return error.TooManyPeers;
    // A lite agent never checks a path itself, so on a shared socket a remote
    // that knows its own credentials could claim another client's address.
    if (config.ice.lite and !options.dedicated_socket) return error.IceLiteNeedsDedicatedSocket;
    var peer_config = config;
    try rt.io.randomSecure(&peer_config.seed);
    peer_config.ice.shard = if (rt.config.shard) |shard| shard.index else null;

    const p = try Peer.create(rt.allocator, peer_config);
    errdefer p.destroy();

    var dedicated: ?*Endpoint = null;
    errdefer if (dedicated) |e| rt.removeEndpoint(e);
    if (options.dedicated_socket) {
        var bind = rt.config.bind;
        if ((options.port_range_begin == 0) != (options.port_range_end == 0) or
            options.port_range_begin > options.port_range_end) return error.InvalidPortRange;
        var port = options.port_range_begin;
        while (true) : (port += 1) {
            bind.setPort(port);
            dedicated = rt.addEndpoint(bind, .{ .dual_stack = rt.dual_stack }, 0, rt.shared.id) catch |err| {
                if (err == error.AddressInUse and port < options.port_range_end) continue;
                return err;
            };
            break;
        }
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

    try rt.ufrags.ensureUnusedCapacity(rt.allocator, 1);
    const index = rt.free.pop() orelse blk: {
        try rt.free.ensureTotalCapacity(rt.allocator, rt.slots.items.len + 1);
        try rt.slots.append(rt.allocator, .{});
        break :blk @as(u32, @intCast(rt.slots.items.len - 1));
    };
    const slot = &rt.slots.items[index];
    slot.context = options.context;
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
    const slot = &rt.slots.items[p.user];
    if (slot.in_dirty) return;
    // The peer stays marked dirty, so the overflow scan finds it.
    rt.dirty.append(rt.allocator, @intCast(p.user)) catch {
        rt.dirty_overflow = true;
        return;
    };
    slot.in_dirty = true;
}

pub fn peer(rt: *Runtime, handle: Handle) ?*Peer {
    if (handle.index >= rt.slots.items.len) return null;
    const slot = &rt.slots.items[handle.index];
    if (slot.generation != handle.generation) return null;
    return slot.peer;
}

/// Bound address of the host socket serving this peer.
pub fn peerAddress(rt: *Runtime, handle: Handle) ?IpAddress {
    _ = rt.peer(handle) orelse return null;
    return (rt.slots.items[handle.index].dedicated orelse rt.shared).socket.local;
}

/// Frees the peer at once. Call `Peer.close` and wait for its `closed`
/// event first to let the remote know.
pub fn destroyPeer(rt: *Runtime, handle: Handle) void {
    const p = rt.peer(handle) orelse return;
    const slot = &rt.slots.items[handle.index];
    // Abort and destruction can arrive in the same inbox drain, before flush.
    if (p.getState() == .closed or p.getState() == .failed) {
        rt.drainTransmits(rt.now(), handle.index, p);
        rt.sendOutgoing();
    }
    if (slot.connection) |c| c.detach();
    slot.connection = null;
    for (slot.routes.items) |key| {
        if (rt.routes.get(key) == handle.index) _ = rt.routes.remove(key);
    }
    slot.routes.clearAndFree(rt.allocator);
    slot.claim = null;
    rt.forgetUfrag(handle.index, slot.ufrag);
    if (slot.previous_ufrag) |previous| rt.forgetUfrag(handle.index, previous);
    slot.previous_ufrag = null;
    rt.releaseEndpoints(slot);
    p.destroy();
    slot.peer = null;
    slot.timer_at = null;
    slot.generation +%= 1;
    rt.free.appendAssumeCapacity(handle.index);
    rt.live -= 1;
}

fn releaseEndpoints(rt: *Runtime, slot: *Slot) void {
    for (&slot.relays) |*relay| {
        if (relay.*) |endpoint| rt.removeEndpoint(endpoint);
        relay.* = null;
    }
    if (slot.dedicated) |endpoint| rt.removeEndpoint(endpoint);
    slot.dedicated = null;
    if (slot.connected) |endpoint| rt.removeEndpoint(endpoint);
    slot.connected = null;
    slot.unconnectable = null;
}

/// Gives other threads access to the peer through a `Connection`, returned
/// with one reference for the caller. From then on its messages and channel
/// events go to the connection; `pollEvent` still returns every event but
/// messages, and the connection decides when the peer's receive is paused.
pub fn attach(rt: *Runtime, handle: Handle, options: Connection.Options) !*Connection {
    const p = rt.peer(handle) orelse return error.InvalidHandle;
    const slot = &rt.slots.items[handle.index];
    if (slot.connection != null) return error.AlreadyAttached;
    const c = try Connection.create(rt.allocator, rt.io, rt, handle, p, options);
    slot.connection = c;
    p.markDirty();
    return c;
}

pub fn serviceConnection(rt: *Runtime, c: *Connection) void {
    const p = rt.peer(c.handle) orelse return;
    c.pump(rt, p);
    rt.queueEvents(c.handle.index);
}

/// Wakes a `poll` blocked in another thread. Thread-safe.
pub fn wake(rt: *Runtime) void {
    rt.poller.wake(rt.io);
}

/// Runs `task` on the runtime's thread during a `poll`, waking it if it is
/// waiting. Thread-safe and lock-free; tasks run in the order posted, and a
/// burst of posts costs one wakeup.
pub fn post(rt: *Runtime, task: *Task) void {
    var head = rt.inbox.load(.monotonic);
    while (true) {
        task.next = head;
        head = rt.inbox.cmpxchgWeak(head, task, .release, .monotonic) orelse break;
    }
    // Only the post that finds the inbox empty has to wake; later ones are
    // picked up by the same drain.
    if (head == null) rt.wake();
}

fn runTasks(rt: *Runtime) void {
    var stack = rt.inbox.swap(null, .acquire);
    var queue: ?*Task = null;
    while (stack) |task| {
        stack = task.next;
        task.next = queue;
        queue = task;
    }
    while (queue) |task| {
        // Read before running: the task may be freed or posted again by `run`.
        queue = task.next;
        task.run(task, rt);
    }
}

/// Sends pending output, waits up to `timeout_ns` (or until the next timer)
/// for datagrams, processes them and any due timers, and sends the results.
pub fn poll(rt: *Runtime, timeout_ns: ?u64) !void {
    rt.runTasks();
    if (rt.timer_retry) {
        rt.timer_retry = false;
        for (rt.slots.items, 0..) |slot, index| {
            if (slot.peer) |p| rt.schedule(@intCast(index), p);
        }
    }
    try rt.flush();

    var current = rt.now();
    var deadline: ?u64 = if (timeout_ns) |t| current + t else null;
    if (rt.nextTimer()) |at| deadline = if (deadline) |d| @min(d, at) else at;
    if (rt.timer_retry) deadline = @min(deadline orelse std.math.maxInt(u64), current + 10 * std.time.ns_per_ms);

    var wait: ?u64 = if (deadline) |d| d -| current else null;
    if (rt.inbox.load(.acquire) != null or rt.event_cursor < rt.eventful.items.len or rt.events_overflow) wait = 0;
    var ready: [64]usize = undefined;
    const count = rt.poller.wait(wait, &ready);
    // Endpoints are only removed outside this loop, so every token is still live.
    for (ready[0..count]) |token| try rt.receiveFrom(@ptrFromInt(token), 0);

    rt.runTasks();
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
    const count = try e.socket.receive(rt.io, wait_ns, &rt.incoming, &rt.incoming_data);
    const current = rt.now();
    for (rt.incoming[0..count]) |in| rt.route(current, e, in.from, in.data);
}

fn route(rt: *Runtime, current: u64, e: *Endpoint, wire_from: IpAddress, data: []const u8) void {
    if (data.len == 0) return;
    // A connected socket can still hold datagrams queued before it connected.
    const owned = if (e.remote) |remote| remote.eql(&wire_from) else true;
    if (e.owner) |index| if (owned) {
        const p = rt.slots.items[index].peer orelse return;
        if (e.id >= net.first_relay) {
            p.handleReceive(current, e.id, wire_from, data);
        } else {
            const from = rt.fromWire(wire_from);
            p.handleReceive(current, if (from == .ip6) net.host_ip6 else net.host_ip4, from, data);
        }
        p.markDirty();
        return;
    };

    const from = rt.fromWire(wire_from);
    const socket = if (from == .ip6) net.host_ip6 else net.host_ip4;
    // STUN never relies on address routes: requests name our ufrag and
    // responses carry a transaction ID we chose, neither of which a spoofed
    // source address can fake.
    const owner = rt.routes.get(.of(from));
    const index = if (stun.isStun(data)) blk: {
        const m = stun.parse(data) catch return;
        if (m.class == .request) {
            const username = m.username orelse return;
            if (username.len < 9 or username[8] != ':') return;
            break :blk rt.ufrags.get(username[0..8].*) orelse return;
        }
        if (rt.transactions.fetchRemove(m.transaction_id)) |entry| {
            _ = rt.peer(entry.value) orelse return;
            break :blk entry.value.index;
        }
        break :blk owner orelse return;
    } else owner orelse return;

    const p = rt.slots.items[index].peer orelse return;
    p.handleReceive(current, socket, from, data);
    // Only a return path the peer verified with its own check may own a route.
    if (owner != index and p.agent.isVerified(socket, null, from)) rt.addRoute(current, index, from);
    p.markDirty();
}

fn rememberTransaction(rt: *Runtime, index: u32, data: []const u8) void {
    if (data.len < stun.header_len or !stun.isStun(data) or data[0] != 0 or data[1] != 1) return;
    const id = data[8..20].*;
    const handle: Handle = .{ .index = index, .generation = rt.slots.items[index].generation };
    if (rt.transactions.getPtr(id)) |owner| {
        // A retransmission reuses its ID; queuing it again would let the
        // older copy evict the entry still in use.
        owner.* = handle;
        return;
    }
    if (rt.transaction_order.len >= max_transactions) {
        const oldest = rt.transaction_order.popFront().?;
        _ = rt.transactions.remove(oldest);
    }
    rt.transactions.put(rt.allocator, id, handle) catch return;
    rt.transaction_order.pushBack(rt.allocator, id) catch {
        _ = rt.transactions.remove(id);
    };
}

fn forgetUfrag(rt: *Runtime, index: u32, ufrag: [8]u8) void {
    if (rt.ufrags.get(ufrag) == index) _ = rt.ufrags.remove(ufrag);
}

/// Routes a restarted peer's new ufrag at once and its old one until the
/// remote has moved to the new credentials.
fn trackUfrag(rt: *Runtime, index: u32, p: *Peer) void {
    const slot = &rt.slots.items[index];
    const current = p.agent.localUfrag()[0..8].*;
    const previous: ?[8]u8 = if (p.agent.previousUfrag()) |u| u[0..8].* else null;
    if (!std.mem.eql(u8, &slot.ufrag, &current)) {
        rt.ufrags.put(rt.allocator, current, index) catch return;
        const kept = if (previous) |u| std.mem.eql(u8, &u, &slot.ufrag) else false;
        if (!kept) rt.forgetUfrag(index, slot.ufrag);
        if (kept and slot.previous_ufrag != null) rt.forgetUfrag(index, slot.previous_ufrag.?);
        slot.previous_ufrag = if (kept) slot.ufrag else slot.previous_ufrag;
        slot.ufrag = current;
    }
    if (slot.previous_ufrag) |old| {
        const still = if (previous) |u| std.mem.eql(u8, &u, &old) else false;
        if (!still) {
            rt.forgetUfrag(index, old);
            slot.previous_ufrag = null;
        }
    }
}

/// A reused NAT mapping needs fresh proof from the new endpoint and
/// silence from the previous one across repeated ICE consent checks.
fn canReplace(slot: *Slot, owner: Handle, other: *Peer, current: u64, address: IpAddress) bool {
    const p = slot.peer.?;
    const path = p.agent.selectedPath() orelse return false;
    if (p.getState() != .connecting or path.relay != null or !path.remote.eql(&address) or
        p.agent.last_response != current) return false;
    if (slot.claim == null or slot.claim.?.owner != owner)
        slot.claim = .{ .owner = owner, .started = current, .next = current };
    const claim = &slot.claim.?;
    if (@max(other.agent.last_response, other.last_authenticated_data) >= claim.started or current < claim.next) return false;
    if (claim.checks == 3) return true;
    claim.checks += 1;
    claim.next = current + 250 * std.time.ns_per_ms;
    other.agent.consent_at = current;
    other.markDirty();
    p.agent.consent_at = claim.next;
    return false;
}

fn addRoute(rt: *Runtime, current: u64, index: u32, address: IpAddress) void {
    const key: RouteKey = .of(address);
    const slot = &rt.slots.items[index];
    const entry = rt.routes.getOrPut(rt.allocator, key) catch return;
    var displaced: ?*Peer = null;
    if (entry.found_existing) {
        const owner = entry.value_ptr.*;
        if (owner == index) return;
        const incumbent = &rt.slots.items[owner];
        if (incumbent.peer) |other| switch (other.getState()) {
            .closed, .failed => {},
            else => {
                const old = other.agent.selectedPath() orelse return;
                if (old.relay == null and old.remote.eql(&address)) {
                    const handle: Handle = .{ .index = owner, .generation = incumbent.generation };
                    if (!canReplace(slot, handle, other, current, address)) return;
                    displaced = other;
                }
            },
        };
    }
    if (slot.routes.items.len >= max_routes_per_peer) {
        // A long-lived peer that keeps moving gives up its oldest address.
        const oldest = slot.routes.orderedRemove(0);
        if (rt.routes.get(oldest) == index) _ = rt.routes.remove(oldest);
    }
    slot.routes.append(rt.allocator, key) catch {
        if (!entry.found_existing) _ = rt.routes.remove(key);
        return;
    };
    entry.value_ptr.* = index;
    slot.claim = null;
    if (displaced) |other| other.abort();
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
    while (rt.dirty.items.len > 0 or rt.dirty_overflow) {
        if (rt.dirty_overflow) {
            rt.dirty_overflow = false;
            for (rt.slots.items, 0..) |slot, index| {
                const p = slot.peer orelse continue;
                if (p.dirty) rt.flushPeer(current, @intCast(index), p);
            }
        }
        std.mem.swap(std.ArrayList(u32), &rt.dirty, &rt.flushing);
        defer rt.flushing.clearRetainingCapacity();
        for (rt.flushing.items) |index| {
            const slot = &rt.slots.items[index];
            slot.in_dirty = false;
            const p = slot.peer orelse continue;
            if (p.dirty) rt.flushPeer(current, index, p);
        }
    }
    rt.sendOutgoing();
}

fn flushPeer(rt: *Runtime, current: u64, index: u32, p: *Peer) void {
    const slot = &rt.slots.items[index];
    // Before the dirty flag clears, so the messages it moves out go in this flush.
    if (slot.connection) |c| c.pump(rt, p);
    p.clearDirty();
    rt.trackUfrag(index, p);
    if (rt.config.shard != null) rt.trackConnected(index, p);
    rt.drainTransmits(current, index, p);
    if (slot.connection) |c| c.refresh(p);
    rt.schedule(index, p);
    rt.queueEvents(index);
}

fn queueEvents(rt: *Runtime, index: u32) void {
    const slot = &rt.slots.items[index];
    if (slot.has_events) return;
    rt.eventful.append(rt.allocator, index) catch {
        rt.events_overflow = true;
        return;
    };
    slot.has_events = true;
}

/// Keeps a sharded peer's connected socket on its verified path, closing it
/// once the peer ends so it cannot shadow a new peer for the same remote.
fn trackConnected(rt: *Runtime, index: u32, p: *Peer) void {
    const slot = &rt.slots.items[index];
    const wanted: ?IpAddress = blk: {
        if (p.getState() == .closed or p.getState() == .failed) break :blk null;
        const path = p.agent.selectedPath() orelse break :blk null;
        if (path.relay != null or path.socket >= net.first_relay or slot.dedicated != null) break :blk null;
        if (!p.agent.isVerified(path.socket, null, path.remote)) break :blk null;
        break :blk rt.toWire(path.remote);
    };
    if (slot.connected) |endpoint| {
        if (wanted) |remote| if (endpoint.remote.?.eql(&remote)) return;
        rt.removeEndpoint(endpoint);
        slot.connected = null;
    }
    const remote = wanted orelse return;
    if (slot.unconnectable) |failed| if (failed.eql(&remote)) return;
    slot.connected = rt.addEndpoint(rt.shared.socket.local, .{
        .dual_stack = rt.dual_stack,
        .reuse_port = true,
        .connect = remote,
    }, index, rt.shared.id) catch {
        // The peer still works when its traffic happens to hash to this shard.
        slot.unconnectable = remote;
        return;
    };
    slot.connected.?.remote = remote;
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
        // ICE can challenge a reused mapping, but DTLS must not cross sessions.
        // In particular, never send the displaced peer's alerts to its successor.
        if (endpoint == rt.shared and !stun.isStun(t.data)) {
            if (rt.routes.get(.of(t.to))) |owner| {
                if (owner != index) continue;
            }
        }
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
    const endpoint = try rt.addEndpoint(any, .{}, index, socket);
    slot.relays[which] = endpoint;
    return endpoint;
}

fn addEndpoint(rt: *Runtime, bind: IpAddress, options: udp.Options, owner: u32, id: net.Socket) !*Endpoint {
    const endpoint = try rt.allocator.create(Endpoint);
    errdefer rt.allocator.destroy(endpoint);
    endpoint.* = .{ .socket = try .open(rt.io, bind, options), .owner = owner, .id = id };
    errdefer endpoint.socket.close(rt.io);
    try rt.poller.add(&endpoint.socket, @intFromPtr(endpoint));
    return endpoint;
}

fn removeEndpoint(rt: *Runtime, endpoint: *Endpoint) void {
    if (rt.outgoing_endpoint == endpoint) rt.sendOutgoing();
    rt.poller.remove(&endpoint.socket);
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
    // Earlier deadlines can bury stale entries indefinitely. Rebuild in
    // retained storage, which already fits every live slot.
    if (rt.timers.count() >= @max(64, 2 * rt.slots.items.len)) {
        rt.timers.clearRetainingCapacity();
        for (rt.slots.items, 0..) |s, i| {
            const deadline = s.timer_at orelse continue;
            if (i == index) continue;
            rt.timers.push(rt.allocator, .{ .at = deadline, .index = @intCast(i), .generation = s.generation }) catch unreachable;
        }
    }
    rt.timers.push(rt.allocator, .{ .at = at, .index = index, .generation = slot.generation }) catch {
        slot.timer_at = null;
        rt.timer_retry = true;
        return;
    };
    slot.timer_at = at;
}

pub fn pollEvent(rt: *Runtime) ?Event {
    while (rt.event_cursor < rt.eventful.items.len) {
        const index = rt.eventful.items[rt.event_cursor];
        const slot = &rt.slots.items[index];
        if (slot.peer) |p| {
            if (nextEvent(slot, p)) |event| return .{ .context = slot.context, .peer = .{ .index = index, .generation = slot.generation }, .event = event };
        }
        slot.has_events = false;
        rt.event_cursor += 1;
    }
    rt.eventful.clearRetainingCapacity();
    rt.event_cursor = 0;
    if (rt.events_overflow) {
        for (rt.slots.items, 0..) |*slot, index| {
            const p = slot.peer orelse continue;
            if (nextEvent(slot, p)) |event| return .{ .context = slot.context, .peer = .{ .index = @intCast(index), .generation = slot.generation }, .event = event };
        }
        rt.events_overflow = false;
    }
    return null;
}

fn nextEvent(slot: *Slot, p: *Peer) ?Peer.Event {
    if (slot.connection) |c| return c.forward(p);
    return p.pollEvent();
}
