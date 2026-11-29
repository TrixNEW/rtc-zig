//! Process CPU time and resident memory, for benchmark reports.

const std = @import("std");
const builtin = @import("builtin");

/// User plus system CPU time of the whole process, in nanoseconds.
pub fn cpuTime() u64 {
    if (builtin.os.tag == .windows) {
        var creation: u64 = undefined;
        var exit: u64 = undefined;
        var kernel: u64 = undefined;
        var user: u64 = undefined;
        if (GetProcessTimes(GetCurrentProcess(), &creation, &exit, &kernel, &user) == 0) return 0;
        return (kernel + user) * 100;
    }
    const usage = std.posix.getrusage(std.posix.rusage.SELF);
    const total_us = (@as(u64, @intCast(usage.utime.sec)) + @as(u64, @intCast(usage.stime.sec))) * std.time.us_per_s +
        @as(u64, @intCast(usage.utime.usec)) + @as(u64, @intCast(usage.stime.usec));
    return total_us * std.time.ns_per_us;
}

const Mallinfo2 = extern struct {
    arena: usize,
    ordblks: usize,
    smblks: usize,
    hblks: usize,
    hblkhd: usize,
    usmblks: usize,
    fsmblks: usize,
    uordblks: usize,
    fordblks: usize,
    keepcost: usize,
};

extern "c" fn mallinfo2() Mallinfo2;

/// Bytes in use from libc malloc (glibc only), which Mbed TLS allocates from.
pub fn libcLiveBytes() u64 {
    if (builtin.os.tag != .linux or builtin.abi.isMusl()) return 0;
    const info = mallinfo2();
    return info.uordblks + info.hblkhd;
}

/// Current resident set size in bytes, or 0 when unavailable.
pub fn residentBytes() u64 {
    if (builtin.os.tag == .windows) {
        var counters: ProcessMemoryCounters = undefined;
        counters.cb = @sizeOf(ProcessMemoryCounters);
        if (K32GetProcessMemoryInfo(GetCurrentProcess(), &counters, @sizeOf(ProcessMemoryCounters)) == 0) return 0;
        return counters.working_set_size;
    }
    if (builtin.os.tag != .linux) return 0;
    // statm: size resident shared ... in pages.
    const linux = std.os.linux;
    var buffer: [128]u8 = undefined;
    const opened = linux.open("/proc/self/statm", .{}, 0);
    if (linux.errno(opened) != .SUCCESS) return 0;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    const read = linux.read(fd, &buffer, buffer.len);
    if (linux.errno(read) != .SUCCESS) return 0;
    var fields = std.mem.tokenizeScalar(u8, buffer[0..read], ' ');
    _ = fields.next();
    const pages = std.fmt.parseInt(u64, fields.next() orelse return 0, 10) catch return 0;
    return pages * std.heap.pageSize();
}

pub const Memory = struct {
    rss: u64 = 0,
    anonymous: u64 = 0,
    anon_huge: u64 = 0,
    private_dirty: u64 = 0,
    threads: u64 = 0,
};

/// Breaks the resident set down from /proc/self/smaps_rollup, to tell heap
/// growth apart from file pages and huge-page promotion. Linux only.
pub fn memory() Memory {
    var result: Memory = .{};
    if (builtin.os.tag != .linux) return result;
    var buffer: [4096]u8 = undefined;
    for ([_][:0]const u8{ "/proc/self/smaps_rollup", "/proc/self/status" }) |path| {
        const text = readProc(path, &buffer) orelse continue;
        var lines = std.mem.tokenizeScalar(u8, text, '\n');
        while (lines.next()) |line| {
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            const key = line[0..colon];
            var words = std.mem.tokenizeAny(u8, line[colon + 1 ..], " \t");
            const value = std.fmt.parseInt(u64, words.next() orelse continue, 10) catch continue;
            if (std.mem.eql(u8, key, "Rss")) result.rss = value * 1024;
            if (std.mem.eql(u8, key, "Anonymous")) result.anonymous = value * 1024;
            if (std.mem.eql(u8, key, "AnonHugePages")) result.anon_huge = value * 1024;
            if (std.mem.eql(u8, key, "Private_Dirty")) result.private_dirty = value * 1024;
            if (std.mem.eql(u8, key, "Threads")) result.threads = value;
        }
    }
    return result;
}

fn readProc(path: [:0]const u8, buffer: []u8) ?[]const u8 {
    const linux = std.os.linux;
    const opened = linux.open(path, .{}, 0);
    if (linux.errno(opened) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(opened);
    defer _ = linux.close(fd);
    const read = linux.read(fd, buffer.ptr, buffer.len);
    if (linux.errno(read) != .SUCCESS) return null;
    return buffer[0..read];
}

const ProcessMemoryCounters = extern struct {
    cb: u32,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
};

extern "kernel32" fn GetCurrentProcess() callconv(.winapi) *anyopaque;
extern "kernel32" fn GetProcessTimes(process: *anyopaque, creation: *u64, exit: *u64, kernel: *u64, user: *u64) callconv(.winapi) c_int;
extern "kernel32" fn K32GetProcessMemoryInfo(process: *anyopaque, counters: *ProcessMemoryCounters, size: u32) callconv(.winapi) c_int;
