//! The `mbedtls_gcm_*` calls behind `MBEDTLS_GCM_ALT`, so gcm.zig can be
//! exported under any prefix and gcm_dispatch.zig can call either
//! implementation, and the checks every implementation must pass.

const std = @import("std");
const c = @import("mbedtls");
const testing = std.testing;

const Context = c.mbedtls_gcm_context;

pub const Api = struct {
    init: *const fn (ctx: *Context) callconv(.c) void,
    free: *const fn (ctx: ?*Context) callconv(.c) void,
    setkey: *const fn (ctx: *Context, cipher: c.mbedtls_cipher_id_t, key: [*]const u8, keybits: c_uint) callconv(.c) c_int,
    crypt_and_tag: *const fn (ctx: *Context, mode: c_int, length: usize, iv: ?[*]const u8, iv_len: usize, add: ?[*]const u8, add_len: usize, input: ?[*]const u8, output: ?[*]u8, tag_len: usize, tag: [*]u8) callconv(.c) c_int,
    auth_decrypt: *const fn (ctx: *Context, length: usize, iv: ?[*]const u8, iv_len: usize, add: ?[*]const u8, add_len: usize, tag: [*]const u8, tag_len: usize, input: ?[*]const u8, output: ?[*]u8) callconv(.c) c_int,
    starts: *const fn (ctx: *Context, mode: c_int, iv: [*]const u8, iv_len: usize) callconv(.c) c_int,
    update_ad: *const fn (ctx: *Context, add: [*]const u8, add_len: usize) callconv(.c) c_int,
    update: *const fn (ctx: *Context, input: [*]const u8, input_length: usize, output: [*]u8, output_size: usize, output_length: *usize) callconv(.c) c_int,
    finish: *const fn (ctx: *Context, output: [*]u8, output_size: usize, output_length: *usize, tag: [*]u8, tag_len: usize) callconv(.c) c_int,
};

pub fn exportAll(comptime api: Api, comptime prefix: []const u8) void {
    inline for (comptime std.meta.fieldNames(Api)) |name| @export(@field(api, name), .{ .name = prefix ++ name });
}

/// The calls exported elsewhere as `prefix` followed by the call's name.
pub fn named(comptime prefix: []const u8) Api {
    var api: Api = undefined;
    inline for (comptime std.meta.fieldNames(Api)) |name| @field(api, name) = @extern(@FieldType(Api, name), .{ .name = prefix ++ name });
    return api;
}

/// Checks the one-shot calls against NIST test vectors, including a forged tag.
pub fn expectVectors(api: Api) !void {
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
        api.init(&ctx);
        defer api.free(&ctx);
        try testing.expectEqual(0, api.setkey(&ctx, c.MBEDTLS_CIPHER_ID_AES, key_bytes.ptr, @intCast(key_bytes.len * 8)));

        var buffer = plain;
        var computed: [16]u8 = undefined;
        try testing.expectEqual(0, api.crypt_and_tag(&ctx, c.MBEDTLS_GCM_ENCRYPT, buffer.len, &iv, iv.len, &ad, ad.len, &buffer, &buffer, 16, &computed));
        try testing.expectEqualSlices(u8, &cipher, &buffer);
        try testing.expectEqualSlices(u8, &tag, &computed);

        try testing.expectEqual(0, api.auth_decrypt(&ctx, buffer.len, &iv, iv.len, &ad, ad.len, &tag, 16, &buffer, &buffer));
        try testing.expectEqualSlices(u8, &plain, &buffer);

        buffer = cipher;
        var forged = tag;
        forged[15] ^= 1;
        try testing.expectEqual(c.MBEDTLS_ERR_GCM_AUTH_FAILED, api.auth_decrypt(&ctx, buffer.len, &iv, iv.len, &ad, ad.len, &forged, 16, &buffer, &buffer));
        try testing.expect(std.mem.allEqual(u8, &buffer, 0));
    }
}

/// Compares encryption of random lengths with Zig's AES-GCM.
pub fn expectMatchesStd(api: Api) !void {
    var prng = std.Random.DefaultPrng.init(5);
    var ctx: c.mbedtls_gcm_context = undefined;
    api.init(&ctx);
    defer api.free(&ctx);
    var key: [16]u8 = undefined;
    prng.fill(&key);
    try testing.expectEqual(0, api.setkey(&ctx, c.MBEDTLS_CIPHER_ID_AES, &key, 128));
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
        try testing.expectEqual(0, api.crypt_and_tag(&ctx, c.MBEDTLS_GCM_ENCRYPT, len, &iv, iv.len, &ad, ad.len, &message, &actual, 16, &tag));
        try testing.expectEqualSlices(u8, expected[0..len], actual[0..len]);
        try testing.expectEqualSlices(u8, &expected_tag, &tag);
    }
}
