//! Addressing and the outgoing datagram queue shared by the protocol layers.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const IpAddress = std.Io.net.IpAddress;

/// Identifies a local socket from the point of view of one peer. The I/O layer
/// decides what each number maps to; the runtime uses `host_ip4`, `host_ip6`,
/// and one socket per TURN server starting at `first_relay`.
pub const Socket = u8;
pub const host_ip4: Socket = 0;
pub const host_ip6: Socket = 1;
pub const first_relay: Socket = 2;

/// Upper bound on any datagram the stack emits or accepts.
pub const max_datagram = 1500;

pub fn sameAddress(a: IpAddress, b: IpAddress) bool {
    return a.eql(&b);
}

pub fn sameHost(a: IpAddress, b: IpAddress) bool {
    return switch (a) {
        .ip4 => |x| b == .ip4 and std.mem.eql(u8, &x.bytes, &b.ip4.bytes),
        .ip6 => |x| b == .ip6 and std.mem.eql(u8, &x.bytes, &b.ip6.bytes),
    };
}

pub fn isIp6(address: IpAddress) bool {
    return address == .ip6;
}

/// Writes the address without its port, IPv6 in RFC 5952 form.
pub fn formatHost(address: IpAddress, w: *std.Io.Writer) std.Io.Writer.Error!void {
    switch (address) {
        .ip4 => |ip| try w.print("{d}.{d}.{d}.{d}", .{ ip.bytes[0], ip.bytes[1], ip.bytes[2], ip.bytes[3] }),
        .ip6 => |ip| {
            const unresolved: std.Io.net.Ip6Address.Unresolved = .{ .bytes = ip.bytes, .interface_name = null };
            try w.print("{f}", .{unresolved});
        },
    }
}

pub const Transmit = struct {
    socket: Socket,
    to: IpAddress,
    data: []const u8,
};

/// FIFO of small control datagrams (STUN, TURN, DTLS handshake). Bulk data is
/// produced on demand into caller buffers and never sits here.
pub const Outbox = struct {
    entries: std.ArrayList(Entry) = .empty,
    bytes: std.ArrayList(u8) = .empty,
    head: usize = 0,
    limit: usize,

    const Entry = struct {
        socket: Socket,
        to: IpAddress,
        offset: u32,
        len: u16,
    };

    pub fn init(limit: usize) Outbox {
        return .{ .limit = limit };
    }

    pub fn deinit(o: *Outbox, allocator: Allocator) void {
        o.entries.deinit(allocator);
        o.bytes.deinit(allocator);
    }

    pub fn isEmpty(o: *const Outbox) bool {
        return o.head == o.entries.items.len;
    }

    pub fn len(o: *const Outbox) usize {
        return o.entries.items.len - o.head;
    }

    /// Returns space for one datagram; `commit` makes it visible.
    pub fn reserve(o: *Outbox, allocator: Allocator, max_len: usize) error{ OutOfMemory, QueueFull }![]u8 {
        if (o.len() >= o.limit) return error.QueueFull;
        try o.entries.ensureUnusedCapacity(allocator, 1);
        try o.bytes.ensureUnusedCapacity(allocator, max_len);
        return o.bytes.unusedCapacitySlice()[0..max_len];
    }

    pub fn commit(o: *Outbox, socket: Socket, to: IpAddress, data_len: usize) void {
        std.debug.assert(data_len <= max_datagram);
        o.entries.appendAssumeCapacity(.{
            .socket = socket,
            .to = to,
            .offset = @intCast(o.bytes.items.len),
            .len = @intCast(data_len),
        });
        o.bytes.items.len += data_len;
    }

    pub fn push(o: *Outbox, allocator: Allocator, socket: Socket, to: IpAddress, data: []const u8) !void {
        const space = try o.reserve(allocator, data.len);
        @memcpy(space[0..data.len], data);
        o.commit(socket, to, data.len);
    }

    /// Copies the oldest datagram into `buffer`. Datagrams larger than the
    /// buffer are dropped, as a send of them could never succeed.
    pub fn pop(o: *Outbox, buffer: []u8) ?Transmit {
        while (!o.isEmpty()) {
            const entry = o.entries.items[o.head];
            o.head += 1;
            const fits = entry.len <= buffer.len;
            if (fits) @memcpy(buffer[0..entry.len], o.bytes.items[entry.offset..][0..entry.len]);
            if (o.isEmpty()) {
                o.head = 0;
                o.entries.clearRetainingCapacity();
                o.bytes.clearRetainingCapacity();
            }
            if (!fits) continue;
            return .{ .socket = entry.socket, .to = entry.to, .data = buffer[0..entry.len] };
        }
        return null;
    }

    /// Releases memory once a burst such as a handshake flight has drained.
    pub fn shrink(o: *Outbox, allocator: Allocator) void {
        if (!o.isEmpty()) return;
        o.entries.clearAndFree(allocator);
        o.bytes.clearAndFree(allocator);
    }
};

test "outbox preserves order and bounds" {
    const allocator = std.testing.allocator;
    var outbox: Outbox = .init(2);
    defer outbox.deinit(allocator);

    const to = try IpAddress.parse("10.0.0.1", 9);
    try outbox.push(allocator, host_ip4, to, "one");
    try outbox.push(allocator, host_ip4, to, "two");
    try std.testing.expectError(error.QueueFull, outbox.push(allocator, host_ip4, to, "three"));

    var buffer: [16]u8 = undefined;
    try std.testing.expectEqualStrings("one", outbox.pop(&buffer).?.data);
    try std.testing.expectEqualStrings("two", outbox.pop(&buffer).?.data);
    try std.testing.expect(outbox.pop(&buffer) == null);
}

test "formats hosts" {
    var buffer: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buffer);
    try formatHost(try IpAddress.parse("2001:db8::1", 1), &w);
    try w.writeByte(' ');
    try formatHost(try IpAddress.parse("192.0.2.7", 1), &w);
    try std.testing.expectEqualStrings("2001:db8::1 192.0.2.7", w.buffered());
}
