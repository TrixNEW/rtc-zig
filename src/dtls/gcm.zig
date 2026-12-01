//! AES-GCM for Mbed TLS (`MBEDTLS_GCM_ALT`) on Zig's AES and GHASH, which
//! keep several blocks in flight and aggregate the GHASH reductions; Mbed
//! TLS's own GCM does one block at a time and was most of the CPU spent per
//! record. Only built when the target has AES and carry-less multiply
//! instructions. Only the one-shot calls the TLS record layer makes are
//! supported; the streaming ones report bad input.

const std = @import("std");
const c = @import("mbedtls");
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

comptime {
    std.debug.assert(@sizeOf(State) <= @sizeOf(c.mbedtls_gcm_context));
    std.debug.assert(@alignOf(State) <= @alignOf(c.mbedtls_gcm_context));
}

fn stateOf(ctx: *c.mbedtls_gcm_context) *State {
    return @ptrCast(@alignCast(ctx));
}

export fn mbedtls_gcm_init(ctx: *c.mbedtls_gcm_context) void {
    stateOf(ctx).* = .{ .key = .none };
}

export fn mbedtls_gcm_free(ctx: ?*c.mbedtls_gcm_context) void {
    const context = ctx orelse return;
    std.crypto.secureZero(u8, std.mem.asBytes(stateOf(context)));
}

export fn mbedtls_gcm_setkey(ctx: *c.mbedtls_gcm_context, cipher: c.mbedtls_cipher_id_t, key: [*]const u8, keybits: c_uint) c_int {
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

export fn mbedtls_gcm_crypt_and_tag(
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
) c_int {
    if (tag_len < 4 or tag_len > 16) return bad_input;
    var full: [16]u8 = undefined;
    const out: []u8 = if (length == 0) &.{} else output.?[0..length];
    const ret = run(stateOf(ctx), mode == c.MBEDTLS_GCM_ENCRYPT, bytes(iv, iv_len), bytes(add, add_len), bytes(input, length), out, &full);
    if (ret != 0) return ret;
    @memcpy(tag[0..tag_len], full[0..tag_len]);
    return 0;
}

export fn mbedtls_gcm_auth_decrypt(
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
) c_int {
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

export fn mbedtls_gcm_starts(ctx: *c.mbedtls_gcm_context, mode: c_int, iv: [*]const u8, iv_len: usize) c_int {
    _ = .{ ctx, mode, iv, iv_len };
    return bad_input;
}

export fn mbedtls_gcm_update_ad(ctx: *c.mbedtls_gcm_context, add: [*]const u8, add_len: usize) c_int {
    _ = .{ ctx, add, add_len };
    return bad_input;
}

export fn mbedtls_gcm_update(ctx: *c.mbedtls_gcm_context, input: [*]const u8, input_length: usize, output: [*]u8, output_size: usize, output_length: *usize) c_int {
    _ = .{ ctx, input, input_length, output, output_size, output_length };
    return bad_input;
}

export fn mbedtls_gcm_finish(ctx: *c.mbedtls_gcm_context, output: [*]u8, output_size: usize, output_length: *usize, tag: [*]u8, tag_len: usize) c_int {
    _ = .{ ctx, output, output_size, output_length, tag, tag_len };
    return bad_input;
}

const testing = std.testing;

test "matches the AES-GCM test vectors" {
    // NIST GCM test case 4 (AES-128) and 16 (AES-256), with associated data.
    const cases = [_]struct { key: []const u8, iv: []const u8, plain: []const u8, ad: []const u8, cipher: []const u8, tag: []const u8 }{
        .{
            .key = "feffe9928665731c6d6a8f9467308308",
            .iv = "cafebabefacedbaddecaf888",
            .plain = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
            .ad = "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            .cipher = "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
            .tag = "5bc94fbc3221a5db94fae95ae7121a47",
        },
        .{
            .key = "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            .iv = "cafebabefacedbaddecaf888",
            .plain = "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
            .ad = "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            .cipher = "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
            .tag = "76fc6ece0f4e1768cddf8853bb2d551b",
        },
    };
    for (cases) |case| {
        var key: [32]u8 = undefined;
        var iv: [12]u8 = undefined;
        var plain: [60]u8 = undefined;
        var ad: [20]u8 = undefined;
        var cipher: [60]u8 = undefined;
        var tag: [16]u8 = undefined;
        const key_bytes = try std.fmt.hexToBytes(&key, case.key);
        _ = try std.fmt.hexToBytes(&iv, case.iv);
        _ = try std.fmt.hexToBytes(&plain, case.plain);
        _ = try std.fmt.hexToBytes(&ad, case.ad);
        _ = try std.fmt.hexToBytes(&cipher, case.cipher);
        _ = try std.fmt.hexToBytes(&tag, case.tag);

        var ctx: c.mbedtls_gcm_context = undefined;
        mbedtls_gcm_init(&ctx);
        defer mbedtls_gcm_free(&ctx);
        try testing.expectEqual(0, mbedtls_gcm_setkey(&ctx, c.MBEDTLS_CIPHER_ID_AES, key_bytes.ptr, @intCast(key_bytes.len * 8)));

        var buffer = plain;
        var computed: [16]u8 = undefined;
        try testing.expectEqual(0, mbedtls_gcm_crypt_and_tag(&ctx, c.MBEDTLS_GCM_ENCRYPT, buffer.len, &iv, iv.len, &ad, ad.len, &buffer, &buffer, 16, &computed));
        try testing.expectEqualSlices(u8, &cipher, &buffer);
        try testing.expectEqualSlices(u8, &tag, &computed);

        try testing.expectEqual(0, mbedtls_gcm_auth_decrypt(&ctx, buffer.len, &iv, iv.len, &ad, ad.len, &tag, 16, &buffer, &buffer));
        try testing.expectEqualSlices(u8, &plain, &buffer);

        buffer = cipher;
        var forged = tag;
        forged[15] ^= 1;
        try testing.expectEqual(auth_failed, mbedtls_gcm_auth_decrypt(&ctx, buffer.len, &iv, iv.len, &ad, ad.len, &forged, 16, &buffer, &buffer));
        try testing.expect(std.mem.allEqual(u8, &buffer, 0));
    }
}

test "agrees with Zig's AES-GCM on random lengths" {
    var prng = std.Random.DefaultPrng.init(5);
    var ctx: c.mbedtls_gcm_context = undefined;
    mbedtls_gcm_init(&ctx);
    defer mbedtls_gcm_free(&ctx);
    var key: [16]u8 = undefined;
    prng.fill(&key);
    try testing.expectEqual(0, mbedtls_gcm_setkey(&ctx, c.MBEDTLS_CIPHER_ID_AES, &key, 128));
    for (0..200) |_| {
        var message: [1500]u8 = undefined;
        const len = prng.random().uintAtMost(usize, message.len);
        prng.fill(message[0..len]);
        var iv: [12]u8 = undefined;
        prng.fill(&iv);
        var ad: [13]u8 = undefined;
        prng.fill(&ad);

        var expected: [1500]u8 = undefined;
        var expected_tag: [16]u8 = undefined;
        std.crypto.aead.aes_gcm.Aes128Gcm.encrypt(expected[0..len], &expected_tag, message[0..len], &ad, iv, key);
        var actual: [1500]u8 = undefined;
        var tag: [16]u8 = undefined;
        try testing.expectEqual(0, mbedtls_gcm_crypt_and_tag(&ctx, c.MBEDTLS_GCM_ENCRYPT, len, &iv, iv.len, &ad, ad.len, &message, &actual, 16, &tag));
        try testing.expectEqualSlices(u8, expected[0..len], actual[0..len]);
        try testing.expectEqualSlices(u8, &expected_tag, &tag);
    }
}
