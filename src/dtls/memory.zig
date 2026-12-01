//! Mbed TLS's allocator, bound at compile time through
//! MBEDTLS_PLATFORM_{CALLOC,FREE}_MACRO. Mbed TLS has no way to pass a
//! context to its allocator, so it cannot use the caller's; this stays on
//! libc and counts live bytes so the cost is visible.

const std = @import("std");

/// Keeps the payload at malloc's alignment where that is 16 or less.
const header = 16;

var live: std.atomic.Value(usize) = .init(0);

export fn rtc_mbedtls_calloc(count: usize, size: usize) ?*anyopaque {
    const bytes = std.math.mul(usize, count, size) catch return null;
    const total = std.math.add(usize, bytes, header) catch return null;
    const raw: [*]u8 = @ptrCast(std.c.malloc(total) orelse return null);
    @memset(raw[header..total], 0);
    std.mem.writeInt(usize, raw[0..@sizeOf(usize)], bytes, .native);
    _ = live.fetchAdd(bytes, .monotonic);
    return raw + header;
}

export fn rtc_mbedtls_free(pointer: ?*anyopaque) void {
    const payload: [*]u8 = @ptrCast(pointer orelse return);
    const raw = payload - header;
    _ = live.fetchSub(std.mem.readInt(usize, raw[0..@sizeOf(usize)], .native), .monotonic);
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
