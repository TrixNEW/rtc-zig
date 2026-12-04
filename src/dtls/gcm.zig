//! AES-GCM for Mbed TLS (`MBEDTLS_GCM_ALT`) on Zig's AES and GHASH, which
//! keep several blocks in flight and aggregate the GHASH reductions; Mbed
//! TLS's own GCM does one block at a time and was most of the CPU spent per
//! record. It needs AES, carry-less multiply and AVX instructions, so it
//! is exported as `mbedtls_gcm_*` only when the target has them, and
//! otherwise as `rtc_gcm_fast_*` for gcm_dispatch.zig (see gcm_api.zig). Only the one-shot
//! calls the TLS record layer makes are supported; the streaming ones report
//! bad input.

const std = @import("std");
const c = @import("mbedtls");
const gcm_api = @import("gcm_api.zig");
const aes = std.crypto.core.aes;
const modes = std.crypto.core.modes;
const Ghash = std.crypto.onetimeauth.Ghash;

const bad_input = c.MBEDTLS_ERR_GCM_BAD_INPUT;
const auth_failed = c.MBEDTLS_ERR_GCM_AUTH_FAILED;
const iv_length = 12;

const State = struct {
    key: union(enum) {
        none,
        aes128: aes.AesEncryptCtx(aes.Aes128),
        aes256: aes.AesEncryptCtx(aes.Aes256),
    },
};

pub const api: gcm_api.Api = .{
    .init = &init,
    .free = &free,
    .setkey = &setkey,
    .crypt_and_tag = &crypt_and_tag,
    .auth_decrypt = &auth_decrypt,
    .starts = &starts,
    .update_ad = &update_ad,
    .update = &update,
    .finish = &finish,
};

fn stateOf(ctx: *c.mbedtls_gcm_context) *State {
    comptime {
        std.debug.assert(@sizeOf(State) <= @sizeOf(c.mbedtls_gcm_context));
        std.debug.assert(@alignOf(State) <= @alignOf(c.mbedtls_gcm_context));
    }
    return @ptrCast(@alignCast(ctx));
}

pub fn init(ctx: *c.mbedtls_gcm_context) callconv(.c) void {
    stateOf(ctx).* = .{ .key = .none };
}

pub fn free(ctx: ?*c.mbedtls_gcm_context) callconv(.c) void {
    const context = ctx orelse return;
    std.crypto.secureZero(u8, std.mem.asBytes(stateOf(context)));
}

pub fn setkey(ctx: *c.mbedtls_gcm_context, cipher: c.mbedtls_cipher_id_t, key: [*]const u8, keybits: c_uint) callconv(.c) c_int {
    if (cipher != c.MBEDTLS_CIPHER_ID_AES) return bad_input;
    const state = stateOf(ctx);
    switch (keybits) {
        128 => state.key = .{ .aes128 = aes.Aes128.initEnc(key[0..16].*) },
        256 => state.key = .{ .aes256 = aes.Aes256.initEnc(key[0..32].*) },
        else => return bad_input,
    }
    return 0;
}

/// Encrypts or decrypts `input` into `output` (which may be the same
/// buffer) and computes the tag over the ciphertext.
fn crypt(comptime Context: type, key: Context, encrypt: bool, iv: *const [iv_length]u8, ad: []const u8, input: []const u8, output: []u8, tag: *[16]u8) void {
    var h: [16]u8 = undefined;
    key.encrypt(&h, &@splat(0));
    defer std.crypto.secureZero(u8, &h);
    var j: [16]u8 = undefined;
    j[0..iv_length].* = iv.*;
    std.mem.writeInt(u32, j[iv_length..][0..4], 1, .big);
    var mask: [16]u8 = undefined;
    key.encrypt(&mask, &j);
    defer std.crypto.secureZero(u8, &mask);

    const blocks = std.math.divCeil(usize, ad.len, 16) catch unreachable;
    const message_blocks = std.math.divCeil(usize, input.len, 16) catch unreachable;
    var mac = Ghash.initForBlockCount(&h, blocks + message_blocks + 1);
    mac.update(ad);
    mac.pad();
    // The tag covers the ciphertext, which is the input when decrypting; hash
    // it before decrypting in place overwrites it.
    if (!encrypt) {
        mac.update(input);
        mac.pad();
    }
    std.mem.writeInt(u32, j[iv_length..][0..4], 2, .big);
    modes.ctr(Context, key, output[0..input.len], input, j, .big);
    if (encrypt) {
        mac.update(output[0..input.len]);
        mac.pad();
    }
    var lengths: [16]u8 = undefined;
    std.mem.writeInt(u64, lengths[0..8], @as(u64, ad.len) * 8, .big);
    std.mem.writeInt(u64, lengths[8..16], @as(u64, input.len) * 8, .big);
    mac.update(&lengths);
    mac.final(tag);
    for (tag, mask) |*t, m| t.* ^= m;
}

fn run(state: *const State, encrypt: bool, iv: []const u8, ad: []const u8, input: []const u8, output: []u8, tag: *[16]u8) c_int {
    if (iv.len != iv_length) return bad_input;
    switch (state.key) {
        .none => return bad_input,
        .aes128 => |key| crypt(@TypeOf(key), key, encrypt, iv[0..iv_length], ad, input, output, tag),
        .aes256 => |key| crypt(@TypeOf(key), key, encrypt, iv[0..iv_length], ad, input, output, tag),
    }
    return 0;
}

fn bytes(ptr: ?[*]const u8, len: usize) []const u8 {
    return if (len == 0) &.{} else ptr.?[0..len];
}

pub fn crypt_and_tag(
    ctx: *c.mbedtls_gcm_context,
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
) callconv(.c) c_int {
    if (tag_len < 4 or tag_len > 16) return bad_input;
    var full: [16]u8 = undefined;
    const out: []u8 = if (length == 0) &.{} else output.?[0..length];
    const ret = run(stateOf(ctx), mode == c.MBEDTLS_GCM_ENCRYPT, bytes(iv, iv_len), bytes(add, add_len), bytes(input, length), out, &full);
    if (ret != 0) return ret;
    @memcpy(tag[0..tag_len], full[0..tag_len]);
    return 0;
}

pub fn auth_decrypt(
    ctx: *c.mbedtls_gcm_context,
    length: usize,
    iv: ?[*]const u8,
    iv_len: usize,
    add: ?[*]const u8,
    add_len: usize,
    tag: [*]const u8,
    tag_len: usize,
    input: ?[*]const u8,
    output: ?[*]u8,
) callconv(.c) c_int {
    if (tag_len < 4 or tag_len > 16) return bad_input;
    var expected: [16]u8 = undefined;
    const out: []u8 = if (length == 0) &.{} else output.?[0..length];
    const ret = run(stateOf(ctx), false, bytes(iv, iv_len), bytes(add, add_len), bytes(input, length), out, &expected);
    if (ret != 0) return ret;
    var diff: u8 = 0;
    for (expected[0..tag_len], tag[0..tag_len]) |a, b| diff |= a ^ b;
    if (diff != 0) {
        std.crypto.secureZero(u8, out);
        return auth_failed;
    }
    return 0;
}

pub fn starts(ctx: *c.mbedtls_gcm_context, mode: c_int, iv: [*]const u8, iv_len: usize) callconv(.c) c_int {
    _ = .{ ctx, mode, iv, iv_len };
    return bad_input;
}

pub fn update_ad(ctx: *c.mbedtls_gcm_context, add: [*]const u8, add_len: usize) callconv(.c) c_int {
    _ = .{ ctx, add, add_len };
    return bad_input;
}

pub fn update(ctx: *c.mbedtls_gcm_context, input: [*]const u8, input_length: usize, output: [*]u8, output_size: usize, output_length: *usize) callconv(.c) c_int {
    _ = .{ ctx, input, input_length, output, output_size, output_length };
    return bad_input;
}

pub fn finish(ctx: *c.mbedtls_gcm_context, output: [*]u8, output_size: usize, output_length: *usize, tag: [*]u8, tag_len: usize) callconv(.c) c_int {
    _ = .{ ctx, output, output_size, output_length, tag, tag_len };
    return bad_input;
}

test "matches the AES-GCM test vectors" {
    try gcm_api.expectVectors(api);
}

test "agrees with Zig's AES-GCM on random lengths" {
    try gcm_api.expectMatchesStd(api);
}
