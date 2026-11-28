//! UDP sockets for the runtime. POSIX systems go through std.Io, which uses
//! sendmmsg on Linux. On Windows, std's sockets cannot be waited on with a
//! timeout yet, so Winsock is used directly with WSAPoll.

const std = @import("std");
const builtin = @import("builtin");
const net = @import("net.zig");
const Io = std.Io;
const IpAddress = net.IpAddress;

pub const Incoming = struct {
    from: IpAddress,
    data: []u8,
};

pub const Outgoing = struct {
    to: IpAddress,
    data: []const u8,
};

/// Kernel buffers sized for bursts from many peers on one socket.
const buffer_bytes = 4 << 20;

pub const Socket = switch (builtin.os.tag) {
    .windows => WindowsSocket,
    .linux => LinuxSocket,
    else => PosixSocket,
};

pub const max_wait = 4096;

/// Waits until at least one socket is readable, setting `ready[i]` for each
/// one that is. Returns false on timeout. Uses poll(2) or WSAPoll, which is
/// linear in the number of sockets; enough for the few sockets of a shared
/// runtime plus its dedicated and relay sockets.
pub fn wait(sockets: []const *Socket, wait_ns: ?u64, ready: []bool) bool {
    std.debug.assert(sockets.len <= max_wait and ready.len >= sockets.len);
    const timeout_ms: i32 = if (wait_ns) |ns| @intCast(@min(std.math.divCeil(u64, ns, std.time.ns_per_ms) catch 0, std.math.maxInt(i32))) else -1;
    if (builtin.os.tag == .windows) {
        var fds: [max_wait]WindowsSocket.PollFd = undefined;
        for (sockets, fds[0..sockets.len]) |s, *fd| fd.* = .{ .fd = s.handle, .events = WindowsSocket.poll_read, .revents = 0 };
        if (WindowsSocket.WSAPoll(&fds, @intCast(sockets.len), timeout_ms) <= 0) return false;
        for (fds[0..sockets.len], ready[0..sockets.len]) |fd, *r| r.* = fd.revents != 0;
        return true;
    }
    var fds: [max_wait]std.posix.pollfd = undefined;
    for (sockets, fds[0..sockets.len]) |s, *fd| fd.* = .{ .fd = s.fd(), .events = std.posix.POLL.IN, .revents = 0 };
    const count = std.posix.poll(fds[0..sockets.len], timeout_ms) catch return false;
    if (count == 0) return false;
    for (fds[0..sockets.len], ready[0..sockets.len]) |fd, *r| r.* = fd.revents != 0;
    return true;
}

const PosixSocket = struct {
    socket: Io.net.Socket,
    local: IpAddress,

    pub fn open(io: Io, address: IpAddress, dual_stack: bool) !PosixSocket {
        const socket = try address.bind(io, .{ .mode = .dgram, .protocol = .udp, .ip6_only = if (dual_stack) false else null });
        const size = std.mem.toBytes(@as(c_int, buffer_bytes));
        // Larger buffers are an optimization; the defaults still work.
        std.posix.setsockopt(socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, &size) catch {};
        std.posix.setsockopt(socket.handle, std.posix.SOL.SOCKET, std.posix.SO.SNDBUF, &size) catch {};
        return .{ .socket = socket, .local = socket.address };
    }

    pub fn close(s: *PosixSocket, io: Io) void {
        s.socket.close(io);
    }

    fn fd(s: *const PosixSocket) std.posix.fd_t {
        return s.socket.handle;
    }

    /// Sends best effort: a datagram the network refuses counts as lost.
    pub fn send(s: *PosixSocket, io: Io, messages: []const Outgoing) void {
        var batch: [64]Io.net.OutgoingMessage = undefined;
        var at: usize = 0;
        while (at < messages.len) {
            const n = @min(messages.len - at, batch.len);
            // By pointer: the kernel reads each address after the loop is done.
            for (messages[at..][0..n], batch[0..n]) |*m, *o| o.* = .{ .address = &m.to, .data_ptr = m.data.ptr, .data_len = m.data.len };
            var sent: usize = 0;
            while (sent < n) {
                const result = io.operate(.{ .net_send = .{ .socket_handle = s.socket.handle, .messages = batch[sent..n], .flags = .{} } }) catch return;
                const maybe_err, const count = result.net_send;
                sent += count + @intFromBool(maybe_err != null);
            }
            at += n;
        }
    }

    pub fn receive(s: *PosixSocket, io: Io, wait_ns: ?u64, out: []Incoming, buffer: []u8) error{Canceled}!usize {
        var messages: [64]Io.net.IncomingMessage = @splat(.init);
        const limit = @min(out.len, messages.len);
        const timeout: Io.Timeout = if (wait_ns) |ns| .{ .duration = .{ .raw = .fromNanoseconds(ns), .clock = .awake } } else .none;
        const maybe_err, const count = s.socket.receiveManyTimeout(io, messages[0..limit], buffer, .{}, timeout);
        if (maybe_err) |err| switch (err) {
            error.Canceled => return error.Canceled,
            // Timeouts end the wait; ICMP errors such as port unreachable say nothing about other peers.
            else => {},
        };
        for (messages[0..count], out[0..count]) |m, *o| o.* = .{ .from = m.from, .data = m.data };
        return count;
    }
};

/// Non-blocking socket driven by poll(2), recvmmsg(2), and sendmmsg(2), so a
/// burst of datagrams costs one system call each way.
const LinuxSocket = struct {
    handle: linux.fd_t,
    local: IpAddress,

    const linux = std.os.linux;
    const sock_dgram = 2;
    const sock_nonblock = 0o4000;
    const sock_cloexec = 0o2000000;
    const sol_socket = 1;
    const so_sndbuf = 7;
    const so_rcvbuf = 8;
    const ipproto_ipv6 = 41;
    const ipv6_v6only = 26;
    const msg_dontwait = 0x40;
    const msg_trunc = 0x20;

    const Storage = linux.sockaddr.storage;

    pub fn open(io: Io, address: IpAddress, dual_stack: bool) !LinuxSocket {
        _ = io;
        const family: u32 = if (address == .ip6) linux.AF.INET6 else linux.AF.INET;
        const created = linux.socket(family, sock_dgram | sock_nonblock | sock_cloexec, 0);
        if (linux.errno(created) != .SUCCESS) return error.SocketCreationFailed;
        const handle: linux.fd_t = @intCast(created);
        errdefer _ = linux.close(handle);

        if (address == .ip6) setOption(handle, ipproto_ipv6, ipv6_v6only, @intFromBool(!dual_stack));
        // Larger buffers are an optimization; the kernel caps them at rmem_max and wmem_max.
        setOption(handle, sol_socket, so_rcvbuf, buffer_bytes);
        setOption(handle, sol_socket, so_sndbuf, buffer_bytes);

        var storage: Storage = undefined;
        const len = toSockaddr(address, &storage);
        switch (linux.errno(linux.bind(handle, @ptrCast(&storage), len))) {
            .SUCCESS => {},
            .ADDRINUSE => return error.AddressInUse,
            else => return error.SocketCreationFailed,
        }
        var name_len: linux.socklen_t = @sizeOf(Storage);
        if (linux.errno(linux.getsockname(handle, @ptrCast(&storage), &name_len)) != .SUCCESS) return error.SocketCreationFailed;
        return .{ .handle = handle, .local = fromSockaddr(&storage) };
    }

    fn setOption(handle: linux.fd_t, level: i32, name: u32, value: c_int) void {
        _ = linux.setsockopt(handle, level, name, std.mem.asBytes(&value), @sizeOf(c_int));
    }

    pub fn close(s: *LinuxSocket, io: Io) void {
        _ = io;
        _ = linux.close(s.handle);
    }

    fn fd(s: *const LinuxSocket) linux.fd_t {
        return s.handle;
    }

    pub fn send(s: *LinuxSocket, io: Io, messages: []const Outgoing) void {
        _ = io;
        var headers: [64]linux.mmsghdr = undefined;
        var names: [64]Storage = undefined;
        var vectors: [64]std.posix.iovec_const = undefined;
        var at: usize = 0;
        while (at < messages.len) {
            const n = @min(messages.len - at, headers.len);
            for (messages[at..][0..n], 0..) |*m, i| {
                const name_len = toSockaddr(m.to, &names[i]);
                vectors[i] = .{ .base = m.data.ptr, .len = m.data.len };
                headers[i] = .{ .hdr = .{
                    .name = @ptrCast(&names[i]),
                    .namelen = name_len,
                    .iov = @ptrCast(&vectors[i]),
                    .iovlen = 1,
                    .control = null,
                    .controllen = 0,
                    .flags = 0,
                }, .len = 0 };
            }
            var sent: usize = 0;
            var retried: ?usize = null;
            var waited = false;
            while (sent < n) {
                const rc = linux.sendmmsg(s.handle, headers[sent..n].ptr, @intCast(n - sent), 0);
                switch (linux.errno(rc)) {
                    .SUCCESS => sent += rc,
                    .INTR => {},
                    // Netfilter refuses a conntrack entry when both ends open the same UDP
                    // flow at once; the entry exists by now, so a second try goes through.
                    .PERM => if (retried == sent) {
                        sent += 1;
                    } else {
                        retried = sent;
                    },
                    .AGAIN => {
                        // The send buffer is full: wait once, briefly, for room, then
                        // treat the rest as lost, which retransmission and congestion
                        // control handle. Waiting longer would stall every peer.
                        if (waited) return;
                        waited = true;
                        var pfd: [1]linux.pollfd = .{.{ .fd = s.handle, .events = linux.POLL.OUT, .revents = 0 }};
                        const rc_poll = linux.poll(&pfd, 1, 1);
                        if (linux.errno(rc_poll) != .SUCCESS or rc_poll == 0) return;
                    },
                    // One unroutable or oversized datagram must not block the others.
                    else => sent += 1,
                }
            }
            at += n;
        }
    }

    pub fn receive(s: *LinuxSocket, io: Io, wait_ns: ?u64, out: []Incoming, buffer: []u8) error{Canceled}!usize {
        _ = io;
        if (wait_ns != 0) {
            const timeout: i32 = if (wait_ns) |ns| @intCast(@min(std.math.divCeil(u64, ns, std.time.ns_per_ms) catch 0, std.math.maxInt(i32))) else -1;
            var pfd: [1]linux.pollfd = .{.{ .fd = s.handle, .events = linux.POLL.IN, .revents = 0 }};
            const rc = linux.poll(&pfd, 1, timeout);
            if (linux.errno(rc) != .SUCCESS or rc == 0) return 0;
        }

        var headers: [64]linux.mmsghdr = undefined;
        var names: [64]Storage = undefined;
        var vectors: [64]std.posix.iovec = undefined;
        const n = @min(out.len, headers.len, buffer.len / net.max_datagram);
        for (0..n) |i| {
            vectors[i] = .{ .base = buffer[i * net.max_datagram ..].ptr, .len = net.max_datagram };
            headers[i] = .{ .hdr = .{
                .name = @ptrCast(&names[i]),
                .namelen = @sizeOf(Storage),
                .iov = @ptrCast(&vectors[i]),
                .iovlen = 1,
                .control = null,
                .controllen = 0,
                .flags = 0,
            }, .len = 0 };
        }
        const rc = linux.recvmmsg(s.handle, &headers, @intCast(n), msg_dontwait, null);
        if (linux.errno(rc) != .SUCCESS) return 0;
        var count: usize = 0;
        for (headers[0..rc], 0..) |h, i| {
            // Anything longer than the stack ever accepts arrives cut short; drop it whole.
            if (h.hdr.flags & msg_trunc != 0) continue;
            out[count] = .{ .from = fromSockaddr(&names[i]), .data = buffer[i * net.max_datagram ..][0..h.len] };
            count += 1;
        }
        return count;
    }

    fn toSockaddr(address: IpAddress, storage: *Storage) linux.socklen_t {
        switch (address) {
            .ip4 => |ip| {
                const sin: *linux.sockaddr.in = @ptrCast(storage);
                sin.* = .{ .port = std.mem.nativeToBig(u16, ip.port), .addr = @bitCast(ip.bytes) };
                return @sizeOf(linux.sockaddr.in);
            },
            .ip6 => |ip| {
                const sin6: *linux.sockaddr.in6 = @ptrCast(storage);
                sin6.* = .{ .port = std.mem.nativeToBig(u16, ip.port), .flowinfo = 0, .addr = ip.bytes, .scope_id = ip.interface.index };
                return @sizeOf(linux.sockaddr.in6);
            },
        }
    }

    fn fromSockaddr(storage: *const Storage) IpAddress {
        if (storage.family == linux.AF.INET6) {
            const sin6: *const linux.sockaddr.in6 = @ptrCast(storage);
            return .{ .ip6 = .{ .bytes = sin6.addr, .port = std.mem.bigToNative(u16, sin6.port), .interface = .{ .index = sin6.scope_id } } };
        }
        const sin: *const linux.sockaddr.in = @ptrCast(storage);
        return .{ .ip4 = .{ .bytes = @bitCast(sin.addr), .port = std.mem.bigToNative(u16, sin.port) } };
    }
};

const WindowsSocket = struct {
    handle: usize,
    local: IpAddress,

    const ws2 = std.os.windows.ws2_32;
    const SOCKET = usize;
    const invalid: SOCKET = ~@as(SOCKET, 0);
    const would_block = 10035;
    const message_size = 10040;
    const connection_reset = 10054;

    const PollFd = extern struct { fd: SOCKET, events: i16, revents: i16 };
    const poll_read: i16 = 0x0100;

    extern "ws2_32" fn WSAStartup(version: u16, data: *[512]u8) callconv(.winapi) c_int;
    extern "ws2_32" fn WSAGetLastError() callconv(.winapi) c_int;
    extern "ws2_32" fn WSAPoll(fds: [*]PollFd, count: u32, timeout: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn WSAIoctl(s: SOCKET, code: u32, in: ?*const anyopaque, in_len: u32, out: ?*anyopaque, out_len: u32, returned: *u32, overlapped: ?*anyopaque, routine: ?*anyopaque) callconv(.winapi) c_int;
    extern "ws2_32" fn socket(af: c_int, kind: c_int, protocol: c_int) callconv(.winapi) SOCKET;
    extern "ws2_32" fn closesocket(s: SOCKET) callconv(.winapi) c_int;
    extern "ws2_32" fn bind(s: SOCKET, name: *const anyopaque, len: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn getsockname(s: SOCKET, name: *anyopaque, len: *c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn setsockopt(s: SOCKET, level: c_int, name: c_int, value: *const anyopaque, len: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn ioctlsocket(s: SOCKET, cmd: i32, arg: *u32) callconv(.winapi) c_int;
    extern "ws2_32" fn sendto(s: SOCKET, buf: [*]const u8, len: c_int, flags: c_int, to: *const anyopaque, to_len: c_int) callconv(.winapi) c_int;
    extern "ws2_32" fn recvfrom(s: SOCKET, buf: [*]u8, len: c_int, flags: c_int, from: *anyopaque, from_len: *c_int) callconv(.winapi) c_int;

    var started: std.atomic.Value(bool) = .init(false);

    pub fn open(io: Io, address: IpAddress, dual_stack: bool) !WindowsSocket {
        _ = io;
        if (!started.swap(true, .acq_rel)) {
            var data: [512]u8 = undefined;
            if (WSAStartup(0x0202, &data) != 0) return error.NetworkUnavailable;
        }

        const family: c_int = if (address == .ip6) ws2.AF.INET6 else ws2.AF.INET;
        const s = socket(family, 2, 17);
        if (s == invalid) return error.SocketCreationFailed;
        errdefer _ = closesocket(s);

        if (address == .ip6) {
            const v6only: c_int = @intFromBool(!dual_stack);
            _ = setsockopt(s, 41, 27, &v6only, @sizeOf(c_int));
        }
        const size: c_int = buffer_bytes;
        _ = setsockopt(s, 0xffff, 0x1002, &size, @sizeOf(c_int));
        _ = setsockopt(s, 0xffff, 0x1001, &size, @sizeOf(c_int));
        // Otherwise an ICMP port unreachable for one peer fails the next receive (SIO_UDP_CONNRESET).
        var off: u32 = 0;
        var returned: u32 = 0;
        _ = WSAIoctl(s, 0x9800000C, &off, @sizeOf(u32), null, 0, &returned, null, null);
        var nonblocking: u32 = 1;
        if (ioctlsocket(s, @bitCast(@as(u32, 0x8004667E)), &nonblocking) != 0) return error.SocketCreationFailed;

        var storage: ws2.sockaddr.storage = undefined;
        const len = toSockaddr(address, &storage);
        if (bind(s, &storage, len) != 0) return error.AddressInUse;
        var name_len: c_int = @sizeOf(ws2.sockaddr.storage);
        if (getsockname(s, &storage, &name_len) != 0) return error.SocketCreationFailed;
        return .{ .handle = s, .local = fromSockaddr(&storage) };
    }

    pub fn close(s: *WindowsSocket, io: Io) void {
        _ = io;
        _ = closesocket(s.handle);
    }

    pub fn send(s: *WindowsSocket, io: Io, messages: []const Outgoing) void {
        _ = io;
        for (messages) |m| {
            var storage: ws2.sockaddr.storage = undefined;
            const len = toSockaddr(m.to, &storage);
            _ = sendto(s.handle, m.data.ptr, @intCast(m.data.len), 0, &storage, len);
        }
    }

    pub fn receive(s: *WindowsSocket, io: Io, wait_ns: ?u64, out: []Incoming, buffer: []u8) error{Canceled}!usize {
        _ = io;
        const timeout: c_int = if (wait_ns) |ns| @intCast(@min(std.math.divCeil(u64, ns, std.time.ns_per_ms) catch 0, std.math.maxInt(c_int))) else -1;
        var fd: PollFd = .{ .fd = s.handle, .events = poll_read, .revents = 0 };
        if (WSAPoll(@ptrCast(&fd), 1, timeout) <= 0) return 0;

        var count: usize = 0;
        var used: usize = 0;
        // Oversized or refused datagrams are skipped, but only so many, so a
        // flood of them cannot keep the thread here.
        var skipped: usize = 0;
        while (count < out.len and buffer.len - used >= net.max_datagram and skipped < out.len) {
            var storage: ws2.sockaddr.storage = undefined;
            var len: c_int = @sizeOf(ws2.sockaddr.storage);
            const slice = buffer[used..][0..net.max_datagram];
            const n = recvfrom(s.handle, slice.ptr, @intCast(slice.len), 0, &storage, &len);
            if (n < 0) {
                const err = WSAGetLastError();
                if (err == message_size or err == connection_reset) {
                    skipped += 1;
                    continue;
                }
                break;
            }
            out[count] = .{ .from = fromSockaddr(&storage), .data = slice[0..@intCast(n)] };
            used += @intCast(n);
            count += 1;
        }
        return count;
    }

    fn toSockaddr(address: IpAddress, storage: *ws2.sockaddr.storage) c_int {
        switch (address) {
            .ip4 => |ip| {
                const sin: *ws2.sockaddr.in = @ptrCast(storage);
                sin.* = .{ .port = std.mem.nativeToBig(u16, ip.port), .addr = @bitCast(ip.bytes) };
                return @sizeOf(ws2.sockaddr.in);
            },
            .ip6 => |ip| {
                const sin6: *ws2.sockaddr.in6 = @ptrCast(storage);
                sin6.* = .{ .port = std.mem.nativeToBig(u16, ip.port), .flowinfo = 0, .addr = ip.bytes, .scope_id = ip.interface.index };
                return @sizeOf(ws2.sockaddr.in6);
            },
        }
    }

    fn fromSockaddr(storage: *const ws2.sockaddr.storage) IpAddress {
        if (storage.family == ws2.AF.INET6) {
            const sin6: *const ws2.sockaddr.in6 = @ptrCast(storage);
            return .{ .ip6 = .{ .bytes = sin6.addr, .port = std.mem.bigToNative(u16, sin6.port), .interface = .{ .index = sin6.scope_id } } };
        }
        const sin: *const ws2.sockaddr.in = @ptrCast(storage);
        return .{ .ip4 = .{ .bytes = @bitCast(sin.addr), .port = std.mem.bigToNative(u16, sin.port) } };
    }
};

test "loopback round trip" {
    var threaded: Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var a = try Socket.open(io, .{ .ip4 = .loopback(0) }, false);
    defer a.close(io);
    var b = try Socket.open(io, .{ .ip4 = .loopback(0) }, false);
    defer b.close(io);

    a.send(io, &.{ .{ .to = b.local, .data = "one" }, .{ .to = b.local, .data = "two" } });
    var out: [8]Incoming = undefined;
    var buffer: [8 * net.max_datagram]u8 = undefined;
    var got: usize = 0;
    while (got < 2) got += try b.receive(io, std.time.ns_per_s, out[got..], buffer[got * net.max_datagram ..]);
    try std.testing.expectEqualStrings("one", out[0].data);
    try std.testing.expectEqualStrings("two", out[1].data);
    try std.testing.expect(out[0].from.eql(&a.local));
    try std.testing.expectEqual(@as(usize, 0), try b.receive(io, 0, &out, &buffer));
}

test "a batch reaches every destination" {
    var threaded: Io.Threaded = .init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var a = try Socket.open(io, .{ .ip4 = .loopback(0) }, false);
    defer a.close(io);
    var b = try Socket.open(io, .{ .ip4 = .loopback(0) }, false);
    defer b.close(io);
    var c = try Socket.open(io, .{ .ip4 = .loopback(0) }, false);
    defer c.close(io);

    a.send(io, &.{ .{ .to = b.local, .data = "for b" }, .{ .to = c.local, .data = "for c" } });
    var out: [4]Incoming = undefined;
    var buffer: [4 * net.max_datagram]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try b.receive(io, std.time.ns_per_s, &out, &buffer));
    try std.testing.expectEqualStrings("for b", out[0].data);
    try std.testing.expectEqual(@as(usize, 1), try c.receive(io, std.time.ns_per_s, &out, &buffer));
    try std.testing.expectEqualStrings("for c", out[0].data);
}
