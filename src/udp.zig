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

pub const Options = struct {
    receive_buffer: c_int = buffer_bytes,
    /// For an IPv6 address, accept IPv4 too.
    dual_stack: bool = false,
    /// Join the `SO_REUSEPORT` group on the address (Linux only).
    reuse_port: bool = false,
    /// Connect to this remote, so the kernel delivers its datagrams here
    /// rather than to the group's unconnected sockets (Linux only).
    connect: ?IpAddress = null,
};

pub const Socket = switch (builtin.os.tag) {
    .windows => WindowsSocket,
    .linux => LinuxSocket,
    else => PosixSocket,
};

/// Waits on many sockets, returning the nonzero token each was registered
/// with; other threads can wake it.
pub const Poller = if (builtin.os.tag == .linux) EpollPoller else PollPoller;

fn timeoutMs(wait_ns: ?u64) i32 {
    const ns = wait_ns orelse return -1;
    return @intCast(@min(std.math.divCeil(u64, ns, std.time.ns_per_ms) catch 0, std.math.maxInt(i32)));
}

/// epoll(7), so waiting costs the same with one socket or thousands, and an
/// eventfd for wakeups that never touch the network.
const EpollPoller = struct {
    epoll: linux.fd_t,
    event: linux.fd_t,

    const linux = std.os.linux;
    /// Tokens are endpoint addresses, so zero is free for the eventfd.
    const wake_token = 0;

    pub fn init(allocator: std.mem.Allocator) !EpollPoller {
        _ = allocator;
        const epoll = linux.epoll_create1(linux.EPOLL.CLOEXEC);
        if (linux.errno(epoll) != .SUCCESS) return error.SystemResources;
        errdefer _ = linux.close(@intCast(epoll));
        const event = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(event) != .SUCCESS) return error.SystemResources;
        var poller: EpollPoller = .{ .epoll = @intCast(epoll), .event = @intCast(event) };
        errdefer _ = linux.close(poller.event);
        try poller.register(poller.event, wake_token);
        return poller;
    }

    pub fn deinit(p: *EpollPoller) void {
        _ = linux.close(p.event);
        _ = linux.close(p.epoll);
    }

    fn register(p: *EpollPoller, fd: linux.fd_t, token: usize) !void {
        var ev: linux.epoll_event = .{ .events = linux.EPOLL.IN, .data = .{ .ptr = token } };
        if (linux.errno(linux.epoll_ctl(p.epoll, linux.EPOLL.CTL_ADD, fd, &ev)) != .SUCCESS) return error.SystemResources;
    }

    pub fn add(p: *EpollPoller, socket: *Socket, token: usize) !void {
        std.debug.assert(token != wake_token);
        try p.register(socket.handle, token);
    }

    pub fn remove(p: *EpollPoller, socket: *Socket) void {
        _ = linux.epoll_ctl(p.epoll, linux.EPOLL.CTL_DEL, socket.handle, null);
    }

    /// Fills `tokens` with readable sockets and returns how many; zero on
    /// timeout or wakeup.
    pub fn wait(p: *EpollPoller, wait_ns: ?u64, tokens: []usize) usize {
        var events: [64]linux.epoll_event = undefined;
        const limit: u32 = @intCast(@min(events.len, tokens.len));
        const rc = linux.epoll_wait(p.epoll, &events, limit, timeoutMs(wait_ns));
        if (linux.errno(rc) != .SUCCESS) return 0;
        var count: usize = 0;
        for (events[0..rc]) |ev| {
            if (ev.data.ptr == wake_token) {
                var value: u64 = undefined;
                _ = linux.read(p.event, std.mem.asBytes(&value), @sizeOf(u64));
                continue;
            }
            tokens[count] = ev.data.ptr;
            count += 1;
        }
        return count;
    }

    /// Thread-safe.
    pub fn wake(p: *EpollPoller, io: Io) void {
        _ = io;
        const one: u64 = 1;
        _ = linux.write(p.event, std.mem.asBytes(&one), @sizeOf(u64));
    }
};

/// poll(2) or WSAPoll over a list kept in step with registrations. Waking
/// sends a datagram to the first socket's own address.
const PollPoller = struct {
    allocator: std.mem.Allocator,
    fds: std.ArrayList(PollFd) = .empty,
    tokens: std.ArrayList(usize) = .empty,
    sockets: std.ArrayList(*Socket) = .empty,
    /// The first socket added, written once before other threads can wake.
    wake_target: ?*Socket = null,
    /// Where the next scan for ready sockets starts, so busy sockets early in
    /// the list cannot starve later ones.
    next: usize = 0,

    const windows = builtin.os.tag == .windows;
    const PollFd = if (windows) WindowsSocket.PollFd else std.posix.pollfd;

    pub fn init(allocator: std.mem.Allocator) !PollPoller {
        return .{ .allocator = allocator };
    }

    pub fn deinit(p: *PollPoller) void {
        p.fds.deinit(p.allocator);
        p.tokens.deinit(p.allocator);
        p.sockets.deinit(p.allocator);
    }

    pub fn add(p: *PollPoller, socket: *Socket, token: usize) !void {
        try p.fds.ensureUnusedCapacity(p.allocator, 1);
        try p.tokens.ensureUnusedCapacity(p.allocator, 1);
        try p.sockets.ensureUnusedCapacity(p.allocator, 1);
        p.fds.appendAssumeCapacity(if (windows)
            .{ .fd = socket.handle, .events = WindowsSocket.poll_read, .revents = 0 }
        else
            .{ .fd = socket.fd(), .events = std.posix.POLL.IN, .revents = 0 });
        p.tokens.appendAssumeCapacity(token);
        p.sockets.appendAssumeCapacity(socket);
        if (p.wake_target == null) p.wake_target = socket;
    }

    pub fn remove(p: *PollPoller, socket: *Socket) void {
        const i = std.mem.indexOfScalar(*Socket, p.sockets.items, socket) orelse return;
        _ = p.fds.swapRemove(i);
        _ = p.tokens.swapRemove(i);
        _ = p.sockets.swapRemove(i);
    }

    /// A wake datagram can be dropped when the socket's buffer is full, so
    /// no wait outlasts this.
    const max_wait_ns = 100 * std.time.ns_per_ms;

    pub fn wait(p: *PollPoller, wait_ns: ?u64, tokens: []usize) usize {
        const fds = p.fds.items;
        const capped = @min(wait_ns orelse max_wait_ns, max_wait_ns);
        const ready = if (windows)
            WindowsSocket.WSAPoll(fds.ptr, @intCast(fds.len), timeoutMs(capped))
        else
            std.posix.poll(fds, timeoutMs(capped)) catch return 0;
        if (ready <= 0) return 0;
        var count: usize = 0;
        const start = if (p.next < fds.len) p.next else 0;
        for (0..fds.len) |offset| {
            const i = (start + offset) % fds.len;
            if (fds[i].revents == 0) continue;
            if (count == tokens.len) {
                p.next = i;
                return count;
            }
            tokens[count] = p.tokens.items[i];
            count += 1;
        }
        p.next = (start + 1) % fds.len;
        return count;
    }

    /// Thread-safe once the first socket is registered; it must stay open.
    pub fn wake(p: *PollPoller, io: Io) void {
        const socket = p.wake_target orelse return;
        var self = socket.local;
        const unspecified = switch (self) {
            .ip4 => |ip| std.mem.allEqual(u8, &ip.bytes, 0),
            .ip6 => |ip| std.mem.allEqual(u8, &ip.bytes, 0),
        };
        if (unspecified) {
            const port = self.getPort();
            self = if (self == .ip6) .{ .ip6 = .loopback(port) } else .{ .ip4 = .loopback(port) };
        }
        socket.send(io, &.{.{ .to = self, .data = &.{0xFF} }});
    }
};

const PosixSocket = struct {
    socket: Io.net.Socket,
    local: IpAddress,

    pub fn open(io: Io, address: IpAddress, options: Options) !PosixSocket {
        if (options.reuse_port or options.connect != null) return error.Unsupported;
        const socket = try address.bind(io, .{ .mode = .dgram, .protocol = .udp, .ip6_only = if (options.dual_stack) false else null });
        const size = std.mem.toBytes(@as(c_int, buffer_bytes));
        const receive_size = std.mem.toBytes(options.receive_buffer);
        // Larger buffers are an optimization; the defaults still work.
        std.posix.setsockopt(socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, &receive_size) catch {};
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
            // The kernel reads each address after the loop, so pass pointers.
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
    const so_reuseport = 15;
    const so_attach_reuseport_cbpf = 51;
    const msg_dontwait = 0x40;
    const msg_trunc = 0x20;

    const Storage = linux.sockaddr.storage;

    pub fn open(io: Io, address: IpAddress, options: Options) !LinuxSocket {
        _ = io;
        const family: u32 = if (address == .ip6) linux.AF.INET6 else linux.AF.INET;
        const created = linux.socket(family, sock_dgram | sock_nonblock | sock_cloexec, 0);
        if (linux.errno(created) != .SUCCESS) return error.SocketCreationFailed;
        const handle: linux.fd_t = @intCast(created);
        errdefer _ = linux.close(handle);

        if (address == .ip6) setOption(handle, ipproto_ipv6, ipv6_v6only, @intFromBool(!options.dual_stack));
        if (options.reuse_port) setOption(handle, sol_socket, so_reuseport, 1);
        // A connected socket carries one peer; the defaults suit it.
        if (options.connect == null) {
            // Larger buffers are an optimization; the kernel caps them at rmem_max and wmem_max.
            setOption(handle, sol_socket, so_rcvbuf, options.receive_buffer);
            setOption(handle, sol_socket, so_sndbuf, buffer_bytes);
        }

        var storage: Storage = undefined;
        const len = toSockaddr(address, &storage);
        switch (linux.errno(linux.bind(handle, @ptrCast(&storage), len))) {
            .SUCCESS => {},
            .ADDRINUSE => return error.AddressInUse,
            else => return error.SocketCreationFailed,
        }
        if (options.connect) |remote| {
            var peer: Storage = undefined;
            const peer_len = toSockaddr(remote, &peer);
            if (linux.errno(linux.connect(handle, @ptrCast(&peer), peer_len)) != .SUCCESS) return error.SocketCreationFailed;
        }
        var name_len: linux.socklen_t = @sizeOf(Storage);
        if (linux.errno(linux.getsockname(handle, @ptrCast(&storage), &name_len)) != .SUCCESS) return error.SocketCreationFailed;
        return .{ .handle = handle, .local = fromSockaddr(&storage) };
    }

    fn setOption(handle: linux.fd_t, level: i32, name: u32, value: c_int) void {
        _ = linux.setsockopt(handle, level, name, std.mem.asBytes(&value), @sizeOf(c_int));
    }

    /// Steers each STUN message to the reuseport socket it names: the first
    /// transaction ID byte for responses, the first USERNAME character for
    /// requests. Anything else falls back to the kernel's flow hash.
    pub fn steer(s: *LinuxSocket, shards: u8) !void {
        const program = steeringProgram(shards);
        const fprog: extern struct { len: u16, filter: [*]const Bpf } = .{ .len = program.len, .filter = &program };
        const rc = linux.setsockopt(s.handle, sol_socket, so_attach_reuseport_cbpf, std.mem.asBytes(&fprog), @sizeOf(@TypeOf(fprog)));
        if (linux.errno(rc) != .SUCCESS) return error.Unsupported;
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

const Bpf = extern struct { code: u16, jt: u8, jf: u8, k: u32 };

/// Attributes searched for USERNAME. Agents put it first or close to it.
const steering_attributes = 6;
const steering_length = 19 + 14 * steering_attributes;

/// Classic BPF for `SO_ATTACH_REUSEPORT_CBPF`. Packet offsets are relative
/// to the UDP payload; M[0] holds the offset of the attribute being looked at.
fn steeringProgram(shards: u8) [steering_length]Bpf {
    const ld = 0x00;
    const ldx = 0x01;
    const st = 0x02;
    const alu = 0x04;
    const jmp = 0x05;
    const ret = 0x06;
    const misc = 0x07;
    const w = 0x00;
    const h = 0x08;
    const b = 0x10;
    const abs = 0x20;
    const ind = 0x40;
    const mem = 0x60;
    const len = 0x80;
    const imm = 0x00;
    const x = 0x08;
    const add = 0x00;
    const sub = 0x10;
    const @"and" = 0x50;
    const ja = 0x00;
    const jeq = 0x10;
    const jge = 0x30;
    const jset = 0x40;
    const tax = 0x00;
    const ret_a = 0x10;

    const found = 11 + 14 * steering_attributes;
    const response = found + 4;
    const fallback = response + 3;

    var p: [steering_length]Bpf = undefined;
    var i: usize = 0;
    const Emit = struct {
        fn op(program: *[steering_length]Bpf, at: *usize, code: u16, k: u32) void {
            program[at.*] = .{ .code = code, .jt = 0, .jf = 0, .k = k };
            at.* += 1;
        }
        fn jump(program: *[steering_length]Bpf, at: *usize, code: u16, k: u32, yes: usize, no: usize) void {
            const next = at.* + 1;
            program[at.*] = .{ .code = code, .jt = @intCast(yes - next), .jf = @intCast(no - next), .k = k };
            at.* += 1;
        }
    };
    const op = Emit.op;
    const jump = Emit.jump;

    op(&p, &i, ld | w | len, 0);
    jump(&p, &i, jmp | jge, 20, i + 1, fallback);
    op(&p, &i, ld | b | abs, 0);
    // STUN starts with two zero bits (RFC 7983).
    jump(&p, &i, jmp | jge, 4, fallback, i + 1);
    op(&p, &i, ld | w | abs, 4);
    jump(&p, &i, jmp | jeq, 0x2112A442, i + 1, fallback);
    op(&p, &i, ld | h | abs, 0);
    jump(&p, &i, jmp | jset, 0x0100, response, i + 1);
    op(&p, &i, ld | imm, 20);
    op(&p, &i, st, 0);
    for (0..steering_attributes) |_| {
        op(&p, &i, ld | mem, 0);
        op(&p, &i, alu | add, 8);
        op(&p, &i, misc | tax, 0);
        op(&p, &i, ld | w | len, 0);
        // The attribute header and a first value byte must be inside the packet.
        jump(&p, &i, jmp | jge | x, 0, i + 1, fallback);
        op(&p, &i, ldx | mem, 0);
        op(&p, &i, ld | h | ind, 0);
        jump(&p, &i, jmp | jeq, 0x0006, found, i + 1);
        op(&p, &i, ld | h | ind, 2);
        op(&p, &i, alu | add, 3);
        op(&p, &i, alu | @"and", 0xFFFC);
        op(&p, &i, alu | add, 4);
        op(&p, &i, alu | add | x, 0);
        op(&p, &i, st, 0);
    }
    op(&p, &i, jmp | ja, @intCast(fallback - (i + 1)));
    std.debug.assert(i == found);
    op(&p, &i, ld | b | ind, 4);
    op(&p, &i, alu | sub, 'A');
    jump(&p, &i, jmp | jge, shards, fallback, i + 1);
    op(&p, &i, ret | ret_a, 0);
    std.debug.assert(i == response);
    op(&p, &i, ld | b | abs, 8);
    jump(&p, &i, jmp | jge, shards, fallback, i + 1);
    op(&p, &i, ret | ret_a, 0);
    std.debug.assert(i == fallback);
    op(&p, &i, ret, 0xFFFF_FFFF);
    std.debug.assert(i == p.len);
    return p;
}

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

    var startup_mutex: Io.Mutex = .init;
    var started: std.atomic.Value(bool) = .init(false);

    fn start(io: Io) !void {
        if (started.load(.acquire)) return;
        startup_mutex.lockUncancelable(io);
        defer startup_mutex.unlock(io);
        if (started.load(.monotonic)) return;
        var data: [512]u8 = undefined;
        if (WSAStartup(0x0202, &data) != 0) return error.NetworkUnavailable;
        started.store(true, .release);
    }

    pub fn open(io: Io, address: IpAddress, options: Options) !WindowsSocket {
        if (options.reuse_port or options.connect != null) return error.Unsupported;
        const dual_stack = options.dual_stack;
        try start(io);

        const family: c_int = if (address == .ip6) ws2.AF.INET6 else ws2.AF.INET;
        const s = socket(family, 2, 17);
        if (s == invalid) return error.SocketCreationFailed;
        errdefer _ = closesocket(s);

        if (address == .ip6) {
            const v6only: c_int = @intFromBool(!dual_stack);
            _ = setsockopt(s, 41, 27, &v6only, @sizeOf(c_int));
        }
        const size: c_int = buffer_bytes;
        _ = setsockopt(s, 0xffff, 0x1002, &options.receive_buffer, @sizeOf(c_int));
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
        if (wait_ns != 0) {
            var fd: PollFd = .{ .fd = s.handle, .events = poll_read, .revents = 0 };
            if (WSAPoll(@ptrCast(&fd), 1, timeoutMs(wait_ns)) <= 0) return 0;
        }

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
    var a = try Socket.open(io, .{ .ip4 = .loopback(0) }, .{});
    defer a.close(io);
    var b = try Socket.open(io, .{ .ip4 = .loopback(0) }, .{});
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
    var a = try Socket.open(io, .{ .ip4 = .loopback(0) }, .{});
    defer a.close(io);
    var b = try Socket.open(io, .{ .ip4 = .loopback(0) }, .{});
    defer b.close(io);
    var c = try Socket.open(io, .{ .ip4 = .loopback(0) }, .{});
    defer c.close(io);

    a.send(io, &.{ .{ .to = b.local, .data = "for b" }, .{ .to = c.local, .data = "for c" } });
    var out: [4]Incoming = undefined;
    var buffer: [4 * net.max_datagram]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try b.receive(io, std.time.ns_per_s, &out, &buffer));
    try std.testing.expectEqualStrings("for b", out[0].data);
    try std.testing.expectEqual(@as(usize, 1), try c.receive(io, std.time.ns_per_s, &out, &buffer));
    try std.testing.expectEqualStrings("for c", out[0].data);
}
