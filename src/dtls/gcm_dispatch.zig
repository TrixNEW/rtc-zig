//! `mbedtls_gcm_*` for x86_64 targets without AES-NI, PCLMULQDQ and AVX:
//! gcm.zig built for them (gcm_fast.zig) when the CPU has them, otherwise
//! Mbed TLS's own GCM (gcm_fallback.c), which detects AES-NI by itself. The
//! choice is made once per process, so a context is only ever touched by the
//! implementation that set it up.

const std = @import("std");
const c = @import("mbedtls");
const gcm_api = @import("gcm_api.zig");

const Context = c.mbedtls_gcm_context;

const fast_api = gcm_api.named("rtc_gcm_fast_");
const fallback_api = gcm_api.named("rtc_mbedtls_gcm_");

fn pick() *const gcm_api.Api {
    return if (fast()) &fast_api else &fallback_api;
}

var support: std.atomic.Value(enum(u8) { unknown, absent, present }) = .init(.unknown);

fn fast() bool {
    return switch (support.load(.monotonic)) {
        .present => true,
        .absent => false,
        .unknown => {
            const present = detect();
            support.store(if (present) .present else .absent, .monotonic);
            return present;
        },
    };
}

fn detect() bool {
    var eax: u32 = undefined;
    var ebx: u32 = undefined;
    var ecx: u32 = undefined;
    var edx: u32 = undefined;
    asm volatile ("cpuid"
        : [_] "={eax}" (eax),
          [_] "={ebx}" (ebx),
          [_] "={ecx}" (ecx),
          [_] "={edx}" (edx),
        : [_] "{eax}" (@as(u32, 1)),
          [_] "{ecx}" (@as(u32, 0)),
    );
    const pclmul = 1 << 1;
    const aes = 1 << 25;
    const osxsave = 1 << 27;
    const avx = 1 << 28;
    const needed: u32 = pclmul | aes | osxsave | avx;
    if (ecx & needed != needed) return false;
    // AVX also needs the OS to save the YMM registers.
    const xcr0 = asm volatile (
        \\ xor %%ecx, %%ecx
        \\ xgetbv
        : [_] "={eax}" (-> u32),
        :
        : .{ .edx = true, .ecx = true });
    return xcr0 & 0b110 == 0b110;
}

export fn mbedtls_gcm_init(ctx: *Context) void {
    pick().init(ctx);
}

export fn mbedtls_gcm_free(ctx: ?*Context) void {
    pick().free(ctx);
}

export fn mbedtls_gcm_setkey(ctx: *Context, cipher: c.mbedtls_cipher_id_t, key: [*]const u8, keybits: c_uint) c_int {
    return pick().setkey(ctx, cipher, key, keybits);
}

export fn mbedtls_gcm_crypt_and_tag(
    ctx: *Context,
    mode: c_int,
    length: usize,
    iv: ?[*]const u8,
    iv_len: usize,
    add: ?[*]const u8,
    add_len: usize,
    input: ?[*]const u8,
    output: ?[*]u8,
    tag_len: usize,
    tag: [*]u8,
) c_int {
    return pick().crypt_and_tag(ctx, mode, length, iv, iv_len, add, add_len, input, output, tag_len, tag);
}

export fn mbedtls_gcm_auth_decrypt(
    ctx: *Context,
    length: usize,
    iv: ?[*]const u8,
    iv_len: usize,
    add: ?[*]const u8,
    add_len: usize,
    tag: [*]const u8,
    tag_len: usize,
    input: ?[*]const u8,
    output: ?[*]u8,
) c_int {
    return pick().auth_decrypt(ctx, length, iv, iv_len, add, add_len, tag, tag_len, input, output);
}

export fn mbedtls_gcm_starts(ctx: *Context, mode: c_int, iv: [*]const u8, iv_len: usize) c_int {
    return pick().starts(ctx, mode, iv, iv_len);
}

export fn mbedtls_gcm_update_ad(ctx: *Context, add: [*]const u8, add_len: usize) c_int {
    return pick().update_ad(ctx, add, add_len);
}

export fn mbedtls_gcm_update(ctx: *Context, input: [*]const u8, input_length: usize, output: [*]u8, output_size: usize, output_length: *usize) c_int {
    return pick().update(ctx, input, input_length, output, output_size, output_length);
}

export fn mbedtls_gcm_finish(ctx: *Context, output: [*]u8, output_size: usize, output_length: *usize, tag: [*]u8, tag_len: usize) c_int {
    return pick().finish(ctx, output, output_size, output_length, tag, tag_len);
}

test "both implementations, and the one picked, pass the AES-GCM checks" {
    var apis: [3]gcm_api.Api = .{ fallback_api, fast_api, undefined };
    inline for (comptime std.meta.fieldNames(gcm_api.Api)) |name| @field(apis[2], name) = &@field(@This(), "mbedtls_gcm_" ++ name);
    for (apis, 0..) |api, i| {
        if (i == 1 and !detect()) continue;
        try gcm_api.expectVectors(api);
        try gcm_api.expectMatchesStd(api);
    }
}
