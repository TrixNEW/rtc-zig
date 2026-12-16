const std = @import("std");

/// Keeps the payload at malloc's alignment where that is 16 or less.
const header = 16;

var live: std.atomic.Value(usize) = .init(0);
var limit: std.atomic.Value(usize) = .init(1024 * 1024 * 1024);

// The C allocator takes no context. A session installs its account on the
// calling thread. Each allocation keeps its own reference because a shared
// certificate may cache data beyond the session that first used it.
const Account = struct {
    bytes: std.atomic.Value(usize) = .init(0),
    refs: std.atomic.Value(usize) = .init(1),
    maximum: usize,
};
threadlocal var current: ?*Account = null;

export fn rtc_mbedtls_set_limit(bytes: usize) void {
    limit.store(bytes, .monotonic);
}

export fn rtc_mbedtls_account(maximum: usize) ?*Account {
    const a = std.heap.c_allocator.create(Account) catch return null;
    a.* = .{ .maximum = maximum };
    return a;
}

export fn rtc_mbedtls_release(a: *Account) void {
    if (a.refs.fetchSub(1, .acq_rel) == 1) std.heap.c_allocator.destroy(a);
}

export fn rtc_mbedtls_swap(a: ?*Account) ?*Account {
    const previous = current;
    current = a;
    return previous;
}

fn reserve(counter: *std.atomic.Value(usize), maximum: usize, bytes: usize) bool {
    var used = counter.load(.monotonic);
    while (bytes <= maximum -| used) {
        used = counter.cmpxchgWeak(used, used + bytes, .monotonic, .monotonic) orelse return true;
    }
    return false;
}

fn release(bytes: usize, account: ?*Account) void {
    _ = live.fetchSub(bytes, .monotonic);
    if (account) |a| {
        _ = a.bytes.fetchSub(bytes, .monotonic);
        rtc_mbedtls_release(a);
    }
}

export fn rtc_mbedtls_calloc(count: usize, size: usize) ?*anyopaque {
    const bytes = std.math.mul(usize, count, size) catch return null;
    const total = std.math.add(usize, bytes, header) catch return null;
    if (bytes == 0 or !reserve(&live, limit.load(.monotonic), bytes)) return null;
    if (current) |a| {
        if (!reserve(&a.bytes, a.maximum, bytes)) {
            _ = live.fetchSub(bytes, .monotonic);
            return null;
        }
        _ = a.refs.fetchAdd(1, .monotonic);
    }
    const raw: [*]u8 = @ptrCast(std.c.malloc(total) orelse {
        release(bytes, current);
        return null;
    });
    @memset(raw[header..total], 0);
    std.mem.writeInt(usize, raw[0..@sizeOf(usize)], bytes, .native);
    std.mem.writeInt(usize, raw[@sizeOf(usize)..][0..@sizeOf(usize)], @intFromPtr(current), .native);
    return raw + header;
}

export fn rtc_mbedtls_free(pointer: ?*anyopaque) void {
    const payload: [*]u8 = @ptrCast(pointer orelse return);
    const raw = payload - header;
    const owner = std.mem.readInt(usize, raw[@sizeOf(usize)..][0..@sizeOf(usize)], .native);
    release(std.mem.readInt(usize, raw[0..@sizeOf(usize)], .native), @ptrFromInt(owner));
    std.c.free(raw);
}

/// Bytes Mbed TLS currently holds, across every peer in the process.
export fn rtc_mbedtls_live_bytes() usize {
    return live.load(.monotonic);
}

test "allocations are zeroed and counted until freed" {
    const before = rtc_mbedtls_live_bytes();
    const p: [*]u8 = @ptrCast(rtc_mbedtls_calloc(3, 100).?);
    for (p[0..300]) |b| try std.testing.expectEqual(@as(u8, 0), b);
    try std.testing.expectEqual(before + 300, rtc_mbedtls_live_bytes());
    rtc_mbedtls_free(p);
    rtc_mbedtls_free(null);
    try std.testing.expectEqual(before, rtc_mbedtls_live_bytes());
    try std.testing.expect(rtc_mbedtls_calloc(std.math.maxInt(usize), 2) == null);
}

test "session and process limits retain ownership through late frees" {
    const before = rtc_mbedtls_live_bytes();
    const old = limit.load(.monotonic);
    defer rtc_mbedtls_set_limit(old);
    rtc_mbedtls_set_limit(before + 64);
    const a = rtc_mbedtls_account(32) orelse return error.OutOfMemory;
    const previous = rtc_mbedtls_swap(a);
    const held = rtc_mbedtls_calloc(4, 8) orelse return error.OutOfMemory;
    try std.testing.expect(rtc_mbedtls_calloc(1, 1) == null);
    _ = rtc_mbedtls_swap(previous);
    rtc_mbedtls_release(a);
    try std.testing.expect(rtc_mbedtls_calloc(33, 1) == null);
    const other = rtc_mbedtls_calloc(32, 1) orelse return error.OutOfMemory;
    rtc_mbedtls_free(held);
    rtc_mbedtls_free(other);
    try std.testing.expectEqual(before, rtc_mbedtls_live_bytes());
}
