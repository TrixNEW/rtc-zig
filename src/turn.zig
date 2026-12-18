//! TURN client over UDP (RFC 8656): allocation with long-term credentials,
//! permissions, channel binding, and refreshes. One client owns one
//! allocation and therefore needs its own local socket, since the server
//! identifies allocations by the client's transport address.

const std = @import("std");
const net = @import("net.zig");
const stun = @import("stun.zig");
const IpAddress = net.IpAddress;
const Allocator = std.mem.Allocator;

const ms = std.time.ns_per_ms;
const s = std.time.ns_per_s;

pub const Server = struct {
    address: IpAddress,
    username: []const u8,
    password: []const u8,
};

pub const Inbound = struct {
    peer: IpAddress,
    data: []const u8,
};

const initial_rto_ms = 250;
const max_attempts = 6;
const permission_refresh = 240 * s;
const channel_refresh = 540 * s;
/// One per remote candidate the ICE agent may pair with the relay.
const max_permissions = 32;
const permission_retry = 5 * s;
/// A server that keeps calling a fresh nonce stale is given up on.
const max_stale_nonces = 3;
const first_channel: u16 = 0x4000;

const Text = struct {
    bytes: [256]u8 = undefined,
    len: u16 = 0,

    fn set(t: *Text, value: []const u8) bool {
        if (value.len > t.bytes.len) return false;
        t.len = @intCast(value.len);
        @memcpy(t.bytes[0..value.len], value);
        return true;
    }

    fn slice(t: *const Text) []const u8 {
        return t.bytes[0..t.len];
    }
};

const Permission = struct {
    peer: IpAddress,
    installed: bool = false,
    refresh_at: u64 = 0,
    retry_at: u64 = 0,
    channel: ?u16 = null,
    channel_bound: bool = false,
    /// The server refused a ChannelBind; Send indications keep working.
    channel_refused: bool = false,
    channel_refresh_at: u64 = 0,
};

const Request = struct {
    kind: enum { allocate, refresh, permission, channel_bind },
    transaction: stun.TransactionId,
    permission: u8 = 0,
    attempts: u8 = 0,
    retransmit_at: u64 = 0,
    stale_nonces: u8 = 0,
};

pub const Client = struct {
    allocator: Allocator,
    random: std.Random,
    socket: net.Socket,
    server: Server,

    state: enum { allocating, allocated, failed, closed } = .allocating,
    /// Set by the ICE agent once the relayed candidate has been advertised.
    announced: bool = false,
    relayed: ?IpAddress = null,
    mapped: ?IpAddress = null,
    realm: Text = .{},
    nonce: Text = .{},
    key: ?[16]u8 = null,
    refresh_at: u64 = 0,
    expires_at: u64 = std.math.maxInt(u64),

    permissions: std.ArrayList(Permission) = .empty,
    requests: std.ArrayList(Request) = .empty,
    started: bool = false,

    pub fn init(allocator: Allocator, random: std.Random, socket: net.Socket, server: Server) Client {
        return .{ .allocator = allocator, .random = random, .socket = socket, .server = server };
    }

    pub fn deinit(c: *Client) void {
        c.permissions.deinit(c.allocator);
        c.requests.deinit(c.allocator);
    }

    pub fn timeout(c: *const Client) ?u64 {
        if (c.state == .failed or c.state == .closed) return null;
        if (!c.started) return 0;
        var next: ?u64 = null;
        for (c.requests.items) |r| {
            if (next == null or r.retransmit_at < next.?) next = r.retransmit_at;
        }
        if (c.state != .allocated) return next;
        next = earliest(next, c.expires_at);
        // A refresh already in flight is covered by its retransmission time.
        if (!c.pending(.refresh, 0)) next = earliest(next, c.refresh_at);
        for (c.permissions.items, 0..) |p, i| {
            if (p.installed and !c.pending(.permission, i)) next = earliest(next, p.refresh_at);
            if (p.channel_bound and !c.pending(.channel_bind, i)) next = earliest(next, p.channel_refresh_at);
        }
        return next;
    }

    fn earliest(current: ?u64, at: u64) u64 {
        return if (current) |value| @min(value, at) else at;
    }

    fn active(c: *Client, now: u64) bool {
        if (c.state == .allocated and now >= c.expires_at) c.state = .failed;
        return c.state != .failed and c.state != .closed;
    }

    pub fn handleTimeout(c: *Client, now: u64, outbox: *net.Outbox) !void {
        if (!c.active(now)) return;
        if (!c.started) {
            c.started = true;
            try c.request(now, .allocate, 0, outbox);
        }

        var i: usize = 0;
        while (i < c.requests.items.len) {
            const r = &c.requests.items[i];
            if (now < r.retransmit_at) {
                i += 1;
                continue;
            }
            if (r.attempts == max_attempts) {
                c.fail(now, c.requests.swapRemove(i));
                continue;
            }
            c.send(now, r, outbox) catch {};
            i += 1;
        }

        if (c.state != .allocated) return;
        if (now >= c.refresh_at and !c.pending(.refresh, 0)) try c.request(now, .refresh, 0, outbox);
        for (c.permissions.items, 0..) |p, index| {
            if (p.installed and now >= p.refresh_at and !c.pending(.permission, index))
                try c.request(now, .permission, @intCast(index), outbox);
            if (p.channel_bound and now >= p.channel_refresh_at and !c.pending(.channel_bind, index))
                try c.request(now, .channel_bind, @intCast(index), outbox);
        }
    }

    fn pending(c: *const Client, kind: @FieldType(Request, "kind"), permission: usize) bool {
        for (c.requests.items) |r| {
            if (r.kind == kind and r.permission == permission) return true;
        }
        return false;
    }

    fn request(c: *Client, now: u64, kind: @FieldType(Request, "kind"), permission: u8, outbox: *net.Outbox) !void {
        return c.requestAgain(now, .{ .kind = kind, .transaction = undefined, .permission = permission }, outbox);
    }

    fn requestAgain(c: *Client, now: u64, from: Request, outbox: *net.Outbox) !void {
        var r: Request = .{ .kind = from.kind, .transaction = undefined, .permission = from.permission, .stale_nonces = from.stale_nonces };
        c.random.bytes(&r.transaction);
        errdefer c.fail(now, r);
        try c.requests.append(c.allocator, r);
        // A send that fails is retried by the retransmit timer, which gives up in the end.
        c.send(now, &c.requests.items[c.requests.items.len - 1], outbox) catch {};
    }

    fn send(c: *Client, now: u64, r: *Request, outbox: *net.Outbox) !void {
        r.attempts += 1;
        r.retransmit_at = now + (@as(u64, initial_rto_ms) << @intCast(r.attempts - 1)) * ms;

        const space = try outbox.reserve(c.allocator, net.max_datagram);
        const method: stun.Method = switch (r.kind) {
            .allocate => .allocate,
            .refresh => .refresh,
            .permission => .create_permission,
            .channel_bind => .channel_bind,
        };
        var b = try stun.Builder.init(space, method, .request, &r.transaction);
        switch (r.kind) {
            .allocate => try b.addU32(.requested_transport, 17 << 24),
            .refresh => {},
            .permission => try b.addXorAddress(.xor_peer_address, c.permissions.items[r.permission].peer),
            .channel_bind => {
                const p = c.permissions.items[r.permission];
                try b.addU32(.channel_number, @as(u32, p.channel.?) << 16);
                try b.addXorAddress(.xor_peer_address, p.peer);
            },
        }
        try c.finishRequest(&b, outbox);
    }

    fn finishRequest(c: *Client, b: *stun.Builder, outbox: *net.Outbox) !void {
        if (c.key) |key| {
            try b.add(.username, c.server.username);
            try b.add(.realm, c.realm.slice());
            try b.add(.nonce, c.nonce.slice());
            try b.addIntegrity(&key);
        }
        try b.addFingerprint();
        outbox.commit(c.socket, c.server.address, b.finish().len);
    }

    pub fn handleResponse(c: *Client, now: u64, m: *const stun.Message, outbox: *net.Outbox) !void {
        if (!c.active(now)) return;
        if (m.class != .success and m.class != .failure) return;
        const index = for (c.requests.items, 0..) |r, i| {
            if (std.mem.eql(u8, &r.transaction, &m.transaction_id)) break i;
        } else return;

        // Only the first 401 may be unauthenticated. Once there is a key, the
        // one unauthenticated answer taken is 438, and it may only change the nonce.
        var authenticated = true;
        if (c.key) |key| {
            authenticated = m.verifyIntegrity(&key);
            if (!authenticated and !(m.class == .failure and m.error_code == 438)) return;
        }
        const r = c.requests.swapRemove(index);

        if (m.class == .failure) {
            const code = m.error_code orelse 0;
            if ((code == 401 and c.key == null) or code == 438) {
                if (code == 438 and r.stale_nonces == max_stale_nonces) return c.fail(now, r);
                const realm = m.realm orelse return c.fail(now, r);
                const nonce = m.nonce orelse return c.fail(now, r);
                if (c.key != null and !std.mem.eql(u8, realm, c.realm.slice())) return c.fail(now, r);
                if (!c.realm.set(realm) or !c.nonce.set(nonce)) return c.fail(now, r);
                c.key = stun.longTermKey(c.server.username, realm, c.server.password);
                var again = r;
                again.stale_nonces += @intFromBool(code == 438);
                return c.requestAgain(now, again, outbox);
            }
            return c.fail(now, r);
        }
        if (!authenticated) return;

        switch (r.kind) {
            .allocate, .refresh => {
                const lifetime: u64 = m.lifetime orelse 600;
                if (lifetime == 0) return c.fail(now, r);
                if (r.kind == .allocate) {
                    c.relayed = m.xor_relayed_address orelse return c.fail(now, r);
                    c.mapped = m.xor_mapped_address;
                }
                c.state = .allocated;
                c.expires_at = now + lifetime * s;
                c.refresh_at = c.expires_at - @min(60 * s, lifetime * s / 2);
            },
            .permission => {
                const p = &c.permissions.items[r.permission];
                p.installed = true;
                p.refresh_at = now + permission_refresh;
            },
            .channel_bind => {
                const p = &c.permissions.items[r.permission];
                p.channel_bound = true;
                p.channel_refresh_at = now + channel_refresh;
            },
        }
    }

    fn fail(c: *Client, now: u64, r: Request) void {
        switch (r.kind) {
            .allocate, .refresh => c.state = .failed,
            .permission => {
                const p = &c.permissions.items[r.permission];
                p.installed = false;
                p.retry_at = now + permission_retry;
            },
            .channel_bind => {
                const p = &c.permissions.items[r.permission];
                p.channel = null;
                p.channel_bound = false;
                p.channel_refused = true;
            },
        }
    }

    fn permissionFor(c: *Client, now: u64, peer: IpAddress, outbox: *net.Outbox) !?u8 {
        for (c.permissions.items, 0..) |p, i| {
            if (!net.sameHost(p.peer, peer) or p.peer.getPort() != peer.getPort()) continue;
            const index: u8 = @intCast(i);
            // Retry refused or unanswered permissions slowly.
            if (!p.installed and now >= p.retry_at and !c.pending(.permission, index)) {
                c.permissions.items[i].retry_at = now + permission_retry;
                try c.request(now, .permission, index, outbox);
            }
            return index;
        }
        if (c.permissions.items.len >= max_permissions) return null;
        try c.permissions.append(c.allocator, .{ .peer = peer });
        const index: u8 = @intCast(c.permissions.items.len - 1);
        try c.request(now, .permission, index, outbox);
        return index;
    }

    /// Binds a channel to `peer` so data uses 4-byte ChannelData framing
    /// instead of Send indications.
    pub fn bindChannel(c: *Client, now: u64, peer: IpAddress, outbox: *net.Outbox) !void {
        if (!c.active(now) or c.state != .allocated) return;
        const index = (try c.permissionFor(now, peer, outbox)) orelse return;
        const p = &c.permissions.items[index];
        if (p.channel != null or p.channel_refused) return;
        p.channel = first_channel + index;
        try c.request(now, .channel_bind, index, outbox);
    }

    /// Queues a control datagram for `peer` through the allocation.
    pub fn sendTo(c: *Client, now: u64, peer: IpAddress, data: []const u8, outbox: *net.Outbox) !void {
        if (!c.active(now) or c.state != .allocated) return;
        // Permissions are installed lazily, so the server may drop the first
        // few checks; ICE retransmits them.
        _ = try c.permissionFor(now, peer, outbox);
        const space = try outbox.reserve(c.allocator, data.len + headroomFor(peer) + 4);
        @memcpy(space[c.headroom(peer)..][0..data.len], data);
        outbox.commit(c.socket, c.server.address, c.wrap(space, data.len, peer));
    }

    /// Bytes to leave in front of a payload for `wrap`.
    pub fn headroom(c: *const Client, peer: IpAddress) usize {
        if (c.boundChannel(peer) != null) return 4;
        return headroomFor(peer);
    }

    fn headroomFor(peer: IpAddress) usize {
        return stun.header_len + (if (net.isIp6(peer)) @as(usize, 24) else 12) + 4;
    }

    fn boundChannel(c: *const Client, peer: IpAddress) ?u16 {
        for (c.permissions.items) |p| {
            if (p.channel_bound and p.peer.eql(&peer)) return p.channel;
        }
        return null;
    }

    /// Frames a payload that was written at `buffer[headroom(peer)..]`, returning
    /// the datagram length. The buffer needs three spare bytes for padding.
    pub fn wrap(c: *const Client, buffer: []u8, payload_len: usize, peer: IpAddress) usize {
        if (c.boundChannel(peer)) |channel| {
            std.mem.writeInt(u16, buffer[0..2], channel, .big);
            std.mem.writeInt(u16, buffer[2..4], @intCast(payload_len), .big);
            return 4 + payload_len;
        }

        var transaction: stun.TransactionId = undefined;
        c.random.bytes(&transaction);
        var b = stun.Builder.init(buffer, .send, .indication, &transaction) catch unreachable;
        b.addXorAddress(.xor_peer_address, peer) catch unreachable;
        // The DATA attribute header lands right in front of the payload, so it stays in place.
        std.mem.writeInt(u16, buffer[b.len..][0..2], @backingInt(stun.Attribute.data), .big);
        std.mem.writeInt(u16, buffer[b.len + 2 ..][0..2], @intCast(payload_len), .big);
        const padded = std.mem.alignForward(usize, payload_len, 4);
        @memset(buffer[b.len + 4 + payload_len ..][0 .. padded - payload_len], 0);
        const total = b.len + 4 + padded;
        std.mem.writeInt(u16, buffer[2..4], @intCast(total - stun.header_len), .big);
        return total;
    }

    /// Extracts relayed data from a datagram the server sent, or returns null
    /// when it is a STUN response for the client itself.
    pub fn unwrap(c: *const Client, bytes: []const u8) ?Inbound {
        if (bytes.len >= 4 and bytes[0] >= 0x40 and bytes[0] <= 0x4F) {
            const channel = std.mem.readInt(u16, bytes[0..2], .big);
            const len = std.mem.readInt(u16, bytes[2..4], .big);
            if (bytes.len - 4 < len) return null;
            for (c.permissions.items) |p| {
                if (p.channel_bound and p.channel == channel) return .{ .peer = p.peer, .data = bytes[4..][0..len] };
            }
            return null;
        }
        const m = stun.parse(bytes) catch return null;
        if (m.method != .data or m.class != .indication) return null;
        const peer = m.xor_peer_address orelse return null;
        // Data indications from peers we never gave permission to are not ours.
        for (c.permissions.items) |p| {
            if (net.sameHost(p.peer, peer)) return .{ .peer = peer, .data = m.data orelse return null };
        }
        return null;
    }

    pub fn deallocate(c: *Client, outbox: *net.Outbox) void {
        if (c.state != .allocated) {
            c.state = .closed;
            return;
        }
        c.state = .closed;
        var transaction: stun.TransactionId = undefined;
        c.random.bytes(&transaction);
        const space = outbox.reserve(c.allocator, net.max_datagram) catch return;
        var b = stun.Builder.init(space, .refresh, .request, &transaction) catch return;
        b.addU32(.lifetime, 0) catch return;
        c.finishRequest(&b, outbox) catch return;
    }
};

const testing = std.testing;

test "allocation and refresh cannot stall when queueing a request fails" {
    var prng = std.Random.DefaultPrng.init(4);
    for ([_]bool{ false, true }) |refresh| {
        var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
        var c = Client.init(failing.allocator(), prng.random(), net.first_relay, .{
            .address = .{ .ip4 = .loopback(3478) },
            .username = "",
            .password = "",
        });
        defer c.deinit();
        var outbox: net.Outbox = .init(1);
        defer outbox.deinit(failing.allocator());
        if (refresh) {
            c.started = true;
            c.state = .allocated;
        }
        try testing.expectError(error.OutOfMemory, c.handleTimeout(0, &outbox));
        try testing.expectEqual(.failed, c.state);
        try testing.expectEqual(null, c.timeout());
    }
}

test "short TURN allocations renew before expiry and cannot outlive a lost or zero refresh" {
    var prng = std.Random.DefaultPrng.init(5);
    const Outcome = enum { deleted, expired, late };
    for ([_]Outcome{ .deleted, .expired, .late }) |outcome| {
        var c = Client.init(testing.allocator, prng.random(), net.first_relay, .{
            .address = .{ .ip4 = .loopback(3478) },
            .username = "",
            .password = "",
        });
        defer c.deinit();
        var outbox: net.Outbox = .init(8);
        defer outbox.deinit(testing.allocator);
        try c.handleTimeout(0, &outbox);
        try c.handleResponse(0, &.{
            .bytes = "",
            .method = .allocate,
            .class = .success,
            .transaction_id = c.requests.items[0].transaction,
            .xor_relayed_address = .{ .ip4 = .loopback(5000) },
            .lifetime = 1,
        }, &outbox);
        try testing.expectEqual(500 * ms, c.timeout().?);
        try c.handleTimeout(500 * ms, &outbox);
        const id = c.requests.items[0].transaction;
        if (outcome != .deleted) {
            try c.handleTimeout(750 * ms, &outbox);
            try testing.expectEqual(s, c.timeout().?);
            if (outcome == .expired) try c.handleTimeout(s, &outbox);
        }
        try c.handleResponse(if (outcome == .deleted) 600 * ms else s + ms, &.{
            .bytes = "",
            .method = .refresh,
            .class = .success,
            .transaction_id = id,
            .lifetime = if (outcome == .deleted) 0 else 600,
        }, &outbox);
        try testing.expectEqual(.failed, c.state);
        try testing.expectEqual(null, c.timeout());
    }
}

test "deallocation releases both anonymous and authenticated TURN allocations once" {
    var prng = std.Random.DefaultPrng.init(6);
    for ([_]bool{ false, true }) |authenticated| {
        var c = Client.init(testing.allocator, prng.random(), net.first_relay, .{
            .address = .{ .ip4 = .loopback(3478) },
            .username = "user",
            .password = "pass",
        });
        defer c.deinit();
        var outbox: net.Outbox = .init(2);
        defer outbox.deinit(testing.allocator);
        c.state = .allocated;
        if (authenticated) c.key = @splat(1);
        c.deallocate(&outbox);
        c.deallocate(&outbox);
        var buffer: [net.max_datagram]u8 = undefined;
        const message = try stun.parse(outbox.pop(&buffer).?.data);
        try testing.expectEqual(.refresh, message.method);
        try testing.expectEqual(0, message.lifetime.?);
        try testing.expectEqual(authenticated, message.integrity_offset != null);
        if (c.key) |key| try testing.expect(message.verifyIntegrity(&key));
        try testing.expect(outbox.isEmpty());
    }
}

test "refreshes in flight do not leave timers in the past" {
    var prng = std.Random.DefaultPrng.init(1);
    var c = Client.init(testing.allocator, prng.random(), net.first_relay, .{
        .address = try IpAddress.parse("192.0.2.1", 3478),
        .username = "user",
        .password = "pass",
    });
    defer c.deinit();
    var outbox: net.Outbox = .init(64);
    defer outbox.deinit(testing.allocator);

    c.started = true;
    c.state = .allocated;
    c.key = @splat(1);
    const peer = try IpAddress.parse("198.51.100.7", 5000);
    try c.bindChannel(0, peer, &outbox);
    c.permissions.items[0].installed = true;
    c.permissions.items[0].channel_bound = true;
    c.requests.clearRetainingCapacity();

    var now: u64 = 600 * s;
    var rounds: usize = 0;
    while (c.state == .allocated) : (rounds += 1) {
        try c.handleTimeout(now, &outbox);
        const next = c.timeout() orelse break;
        try testing.expect(next > now);
        now = next;
        var buffer: [net.max_datagram]u8 = undefined;
        while (outbox.pop(&buffer)) |_| {}
    }
    try testing.expectEqual(.failed, c.state);
    try testing.expect(rounds < 50);
}

test "a refused permission is asked for again later" {
    var prng = std.Random.DefaultPrng.init(2);
    var c = Client.init(testing.allocator, prng.random(), net.first_relay, .{
        .address = try IpAddress.parse("192.0.2.1", 3478),
        .username = "user",
        .password = "pass",
    });
    defer c.deinit();
    var outbox: net.Outbox = .init(64);
    defer outbox.deinit(testing.allocator);
    c.started = true;
    c.state = .allocated;

    const peer = try IpAddress.parse("198.51.100.7", 5000);
    _ = try c.permissionFor(0, peer, &outbox);
    c.fail(0, c.requests.swapRemove(0));
    _ = try c.permissionFor(1 * s, peer, &outbox);
    try testing.expectEqual(@as(usize, 0), c.requests.items.len);
    _ = try c.permissionFor(permission_retry, peer, &outbox);
    try testing.expectEqual(@as(usize, 1), c.requests.items.len);
}

test "long realms and nonces still fit, and endless stale nonces end the allocation" {
    var prng = std.Random.DefaultPrng.init(3);
    var c = Client.init(testing.allocator, prng.random(), net.first_relay, .{
        .address = try IpAddress.parse("192.0.2.1", 3478),
        .username = "user",
        .password = "pass",
    });
    defer c.deinit();
    var outbox: net.Outbox = .init(64);
    defer outbox.deinit(testing.allocator);
    try c.handleTimeout(0, &outbox);
    var buffer: [net.max_datagram]u8 = undefined;
    const realm: [250]u8 = @splat('r');
    var nonce: [250]u8 = @splat('n');

    var rounds: u8 = 0;
    while (c.state != .failed and rounds < 10) : (rounds += 1) {
        var sent: usize = 0;
        while (outbox.pop(&buffer)) |_| sent += 1;
        try testing.expectEqual(1, sent);
        var response: [net.max_datagram]u8 = undefined;
        var b = try stun.Builder.init(&response, .allocate, .failure, &c.requests.items[0].transaction);
        try b.addErrorCode(if (rounds == 0) 401 else 438, "");
        try b.add(.realm, &realm);
        nonce[0] = 'a' + rounds;
        try b.add(.nonce, &nonce);
        const m = try stun.parse(b.finish());
        try c.handleResponse(rounds, &m, &outbox);
    }
    try testing.expectEqual(.failed, c.state);
    try testing.expectEqual(1 + max_stale_nonces + 1, rounds);
}
