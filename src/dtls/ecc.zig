//! ECDH and ECDSA for Mbed TLS, backed by Zig's constant-time P-256, P-384,
//! and X25519. The `*_ALT` macros in rtc_mbedtls_config.h compile out Mbed
//! TLS's generic bignum versions of these four functions, which made up most
//! of a handshake's CPU time. Mbed TLS still does all parsing, encoding, and
//! protocol logic around them.

const std = @import("std");
const c = @import("mbedtls");

const P256 = std.crypto.ecc.P256;
const P384 = std.crypto.ecc.P384;
const X25519 = std.crypto.dh.X25519;

const Rng = ?*const fn (?*anyopaque, [*c]u8, usize) callconv(.c) c_int;

const bad_input = c.MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
const unsupported = c.MBEDTLS_ERR_ECP_FEATURE_UNAVAILABLE;
const random_failed = c.MBEDTLS_ERR_ECP_RANDOM_FAILED;
const verify_failed = c.MBEDTLS_ERR_ECP_VERIFY_FAILED;

/// A random scalar is drawn with this many attempts before giving up; each
/// one fails with probability around 2^-128.
const max_attempts = 8;

fn Weierstrass(comptime Curve: type) type {
    return struct {
        const len = Curve.Fe.encoded_length;
        const Scalar = Curve.scalar.Scalar;
        const Wide = [if (len == 32) 48 else 64]u8;

        /// Interprets big-endian bytes as an integer and reduces it mod n.
        /// Used for hashes and x-coordinates, which may exceed n.
        fn reduce(bytes: []const u8) Scalar {
            var wide: Wide = @splat(0);
            const used = @min(bytes.len, len);
            // A hash longer than n keeps its leftmost bits (SEC 1 section 4.1.3).
            @memcpy(wide[wide.len - used ..], bytes[0..used]);
            return if (len == 32) Scalar.fromBytes48(wide, .big) else Scalar.fromBytes64(wide, .big);
        }

        fn randomScalar(f_rng: Rng, p_rng: ?*anyopaque) error{ RandomFailed, Unlucky }!Scalar {
            const rng = f_rng orelse return error.RandomFailed;
            for (0..max_attempts) |_| {
                var wide: Wide = undefined;
                defer std.crypto.secureZero(u8, &wide);
                if (rng(p_rng, &wide, wide.len) != 0) return error.RandomFailed;
                const k = if (len == 32) Scalar.fromBytes48(wide, .big) else Scalar.fromBytes64(wide, .big);
                if (!k.isZero()) return k;
            }
            return error.Unlucky;
        }

        fn readScalar(mpi: *const c.mbedtls_mpi) ?Scalar {
            var bytes: [len]u8 = undefined;
            defer std.crypto.secureZero(u8, &bytes);
            if (c.mbedtls_mpi_write_binary(mpi, &bytes, len) != 0) return null;
            const scalar = Scalar.fromBytes(bytes, .big) catch return null;
            return if (scalar.isZero()) null else scalar;
        }

        fn writeScalar(mpi: *c.mbedtls_mpi, scalar: Scalar) c_int {
            var bytes = scalar.toBytes(.big);
            defer std.crypto.secureZero(u8, &bytes);
            return c.mbedtls_mpi_read_binary(mpi, &bytes, len);
        }

        fn readPoint(grp: *const c.mbedtls_ecp_group, point: *const c.mbedtls_ecp_point) ?Curve {
            var sec1: [1 + 2 * len]u8 = undefined;
            var written: usize = 0;
            if (c.mbedtls_ecp_point_write_binary(grp, point, c.MBEDTLS_ECP_PF_UNCOMPRESSED, &written, &sec1, sec1.len) != 0) return null;
            return Curve.fromSec1(sec1[0..written]) catch null;
        }

        fn genPublic(grp: *c.mbedtls_ecp_group, d: *c.mbedtls_mpi, q: *c.mbedtls_ecp_point, f_rng: Rng, p_rng: ?*anyopaque) c_int {
            var secret = randomScalar(f_rng, p_rng) catch return random_failed;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&secret));
            var secret_bytes = secret.toBytes(.big);
            defer std.crypto.secureZero(u8, &secret_bytes);
            const public = Curve.basePoint.mul(secret_bytes, .big) catch return bad_input;
            const sec1 = public.toUncompressedSec1();
            const ret = c.mbedtls_ecp_point_read_binary(grp, q, &sec1, sec1.len);
            if (ret != 0) return ret;
            return writeScalar(d, secret);
        }

        fn computeShared(grp: *c.mbedtls_ecp_group, z: *c.mbedtls_mpi, q: *const c.mbedtls_ecp_point, d: *const c.mbedtls_mpi) c_int {
            const peer = readPoint(grp, q) orelse return bad_input;
            var secret = readScalar(d) orelse return bad_input;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&secret));
            var secret_bytes = secret.toBytes(.big);
            defer std.crypto.secureZero(u8, &secret_bytes);
            var shared = peer.mul(secret_bytes, .big) catch return bad_input;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&shared));
            var x = shared.affineCoordinates().x.toBytes(.big);
            defer std.crypto.secureZero(u8, &x);
            return c.mbedtls_mpi_read_binary(z, &x, len);
        }

        fn sign(r: *c.mbedtls_mpi, s: *c.mbedtls_mpi, d: *const c.mbedtls_mpi, hash: []const u8, f_rng: Rng, p_rng: ?*anyopaque) c_int {
            var secret = readScalar(d) orelse return bad_input;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&secret));
            const e = reduce(hash);
            for (0..max_attempts) |_| {
                // A leaked nonce reveals the key, so no copy of it outlives the attempt.
                var k = randomScalar(f_rng, p_rng) catch |err| return switch (err) {
                    error.RandomFailed => random_failed,
                    error.Unlucky => bad_input,
                };
                defer std.crypto.secureZero(u8, std.mem.asBytes(&k));
                var k_bytes = k.toBytes(.big);
                defer std.crypto.secureZero(u8, &k_bytes);
                const point = Curve.basePoint.mul(k_bytes, .big) catch continue;
                const r_scalar = reduce(&point.affineCoordinates().x.toBytes(.big));
                if (r_scalar.isZero()) continue;
                var k_inverse = k.invert();
                defer std.crypto.secureZero(u8, std.mem.asBytes(&k_inverse));
                // r·d and e + r·d each reveal the key too.
                var rd = r_scalar.mul(secret);
                defer std.crypto.secureZero(u8, std.mem.asBytes(&rd));
                var sum = e.add(rd);
                defer std.crypto.secureZero(u8, std.mem.asBytes(&sum));
                const s_scalar = k_inverse.mul(sum);
                if (s_scalar.isZero()) continue;
                const ret = writeScalar(r, r_scalar);
                if (ret != 0) return ret;
                return writeScalar(s, s_scalar);
            }
            return bad_input;
        }

        fn verify(grp: *c.mbedtls_ecp_group, hash: []const u8, q: *const c.mbedtls_ecp_point, r: *const c.mbedtls_mpi, s: *const c.mbedtls_mpi) c_int {
            const public = readPoint(grp, q) orelse return bad_input;
            const r_scalar = readScalar(r) orelse return verify_failed;
            const s_scalar = readScalar(s) orelse return verify_failed;
            const s_inverse = s_scalar.invert();
            const u_1 = reduce(hash).mul(s_inverse);
            const u_2 = r_scalar.mul(s_inverse);
            const point = Curve.mulDoubleBasePublic(Curve.basePoint, u_1.toBytes(.big), public, u_2.toBytes(.big), .big) catch return verify_failed;
            const x = reduce(&point.affineCoordinates().x.toBytes(.big));
            return if (x.equivalent(r_scalar)) 0 else verify_failed;
        }
    };
}

const p256 = Weierstrass(P256);
const p384 = Weierstrass(P384);

/// Curve25519 points travel as the little-endian u-coordinate in X, which
/// is how Mbed TLS stores Montgomery points.
const x25519 = struct {
    fn genPublic(grp: *c.mbedtls_ecp_group, d: *c.mbedtls_mpi, q: *c.mbedtls_ecp_point, f_rng: Rng, p_rng: ?*anyopaque) c_int {
        const rng = f_rng orelse return random_failed;
        var secret: [X25519.secret_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &secret);
        if (rng(p_rng, &secret, secret.len) != 0) return random_failed;
        // Stored clamped, the form mbedtls_ecp_check_privkey expects (RFC 7748 section 5).
        secret[0] &= 248;
        secret[31] = (secret[31] & 127) | 64;
        const public = X25519.recoverPublicKey(secret);
        const ret = c.mbedtls_ecp_point_read_binary(grp, q, &public, public.len);
        if (ret != 0) return ret;
        return c.mbedtls_mpi_read_binary_le(d, &secret, secret.len);
    }

    fn computeShared(grp: *c.mbedtls_ecp_group, z: *c.mbedtls_mpi, q: *const c.mbedtls_ecp_point, d: *const c.mbedtls_mpi) c_int {
        var public: [X25519.public_length]u8 = undefined;
        var written: usize = 0;
        if (c.mbedtls_ecp_point_write_binary(grp, q, c.MBEDTLS_ECP_PF_UNCOMPRESSED, &written, &public, public.len) != 0 or
            written != public.len) return bad_input;
        var secret: [X25519.secret_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &secret);
        if (c.mbedtls_mpi_write_binary_le(d, &secret, secret.len) != 0) return bad_input;
        // Low-order points give an all-zero secret, which scalarmult rejects.
        var shared = X25519.scalarmult(secret, public) catch return bad_input;
        defer std.crypto.secureZero(u8, &shared);
        return c.mbedtls_mpi_read_binary_le(z, &shared, shared.len);
    }
};

export fn mbedtls_ecdh_gen_public(grp: *c.mbedtls_ecp_group, d: *c.mbedtls_mpi, q: *c.mbedtls_ecp_point, f_rng: Rng, p_rng: ?*anyopaque) c_int {
    return switch (grp.id) {
        c.MBEDTLS_ECP_DP_SECP256R1 => p256.genPublic(grp, d, q, f_rng, p_rng),
        c.MBEDTLS_ECP_DP_SECP384R1 => p384.genPublic(grp, d, q, f_rng, p_rng),
        c.MBEDTLS_ECP_DP_CURVE25519 => x25519.genPublic(grp, d, q, f_rng, p_rng),
        else => unsupported,
    };
}

export fn mbedtls_ecdh_compute_shared(grp: *c.mbedtls_ecp_group, z: *c.mbedtls_mpi, q: *const c.mbedtls_ecp_point, d: *const c.mbedtls_mpi, f_rng: Rng, p_rng: ?*anyopaque) c_int {
    _ = f_rng;
    _ = p_rng;
    return switch (grp.id) {
        c.MBEDTLS_ECP_DP_SECP256R1 => p256.computeShared(grp, z, q, d),
        c.MBEDTLS_ECP_DP_SECP384R1 => p384.computeShared(grp, z, q, d),
        c.MBEDTLS_ECP_DP_CURVE25519 => x25519.computeShared(grp, z, q, d),
        else => unsupported,
    };
}

export fn mbedtls_ecdsa_sign(grp: *c.mbedtls_ecp_group, r: *c.mbedtls_mpi, s: *c.mbedtls_mpi, d: *const c.mbedtls_mpi, buf: [*]const u8, blen: usize, f_rng: Rng, p_rng: ?*anyopaque) c_int {
    return switch (grp.id) {
        c.MBEDTLS_ECP_DP_SECP256R1 => p256.sign(r, s, d, buf[0..blen], f_rng, p_rng),
        c.MBEDTLS_ECP_DP_SECP384R1 => p384.sign(r, s, d, buf[0..blen], f_rng, p_rng),
        else => unsupported,
    };
}

export fn mbedtls_ecdsa_verify(grp: *c.mbedtls_ecp_group, buf: [*]const u8, blen: usize, q: *const c.mbedtls_ecp_point, r: *const c.mbedtls_mpi, s: *const c.mbedtls_mpi) c_int {
    return switch (grp.id) {
        c.MBEDTLS_ECP_DP_SECP256R1 => p256.verify(grp, buf[0..blen], q, r, s),
        c.MBEDTLS_ECP_DP_SECP384R1 => p384.verify(grp, buf[0..blen], q, r, s),
        else => unsupported,
    };
}

const testing = std.testing;

fn testRng(context: ?*anyopaque, output: [*c]u8, len: usize) callconv(.c) c_int {
    const random: *std.Random.DefaultPrng = @ptrCast(@alignCast(context.?));
    random.fill(output[0..len]);
    return 0;
}

test "ECDH agrees on every supported group" {
    var prng = std.Random.DefaultPrng.init(1);
    for ([_]c.mbedtls_ecp_group_id{ c.MBEDTLS_ECP_DP_SECP256R1, c.MBEDTLS_ECP_DP_SECP384R1, c.MBEDTLS_ECP_DP_CURVE25519 }) |id| {
        var grp: c.mbedtls_ecp_group = undefined;
        c.mbedtls_ecp_group_init(&grp);
        defer c.mbedtls_ecp_group_free(&grp);
        try testing.expectEqual(0, c.mbedtls_ecp_group_load(&grp, id));

        var d_a: c.mbedtls_mpi = undefined;
        var d_b: c.mbedtls_mpi = undefined;
        var z_a: c.mbedtls_mpi = undefined;
        var z_b: c.mbedtls_mpi = undefined;
        var q_a: c.mbedtls_ecp_point = undefined;
        var q_b: c.mbedtls_ecp_point = undefined;
        for ([_]*c.mbedtls_mpi{ &d_a, &d_b, &z_a, &z_b }) |m| c.mbedtls_mpi_init(m);
        defer for ([_]*c.mbedtls_mpi{ &d_a, &d_b, &z_a, &z_b }) |m| c.mbedtls_mpi_free(m);
        c.mbedtls_ecp_point_init(&q_a);
        defer c.mbedtls_ecp_point_free(&q_a);
        c.mbedtls_ecp_point_init(&q_b);
        defer c.mbedtls_ecp_point_free(&q_b);

        try testing.expectEqual(0, mbedtls_ecdh_gen_public(&grp, &d_a, &q_a, testRng, &prng));
        try testing.expectEqual(0, mbedtls_ecdh_gen_public(&grp, &d_b, &q_b, testRng, &prng));
        try testing.expectEqual(0, c.mbedtls_ecp_check_pubkey(&grp, &q_a));
        try testing.expectEqual(0, mbedtls_ecdh_compute_shared(&grp, &z_a, &q_b, &d_a, null, null));
        try testing.expectEqual(0, mbedtls_ecdh_compute_shared(&grp, &z_b, &q_a, &d_b, null, null));
        try testing.expectEqual(0, c.mbedtls_mpi_cmp_mpi(&z_a, &z_b));

        var q_ref: c.mbedtls_ecp_point = undefined;
        c.mbedtls_ecp_point_init(&q_ref);
        defer c.mbedtls_ecp_point_free(&q_ref);
        try testing.expectEqual(0, c.mbedtls_ecp_mul(&grp, &q_ref, &d_a, &grp.G, testRng, &prng));
        try testing.expectEqual(0, c.mbedtls_ecp_point_cmp(&q_ref, &q_a));
    }
}

test "ECDSA signatures verify and tampering is caught" {
    var prng = std.Random.DefaultPrng.init(2);
    for ([_]c.mbedtls_ecp_group_id{ c.MBEDTLS_ECP_DP_SECP256R1, c.MBEDTLS_ECP_DP_SECP384R1 }) |id| {
        var grp: c.mbedtls_ecp_group = undefined;
        c.mbedtls_ecp_group_init(&grp);
        defer c.mbedtls_ecp_group_free(&grp);
        try testing.expectEqual(0, c.mbedtls_ecp_group_load(&grp, id));

        var d: c.mbedtls_mpi = undefined;
        var r: c.mbedtls_mpi = undefined;
        var s: c.mbedtls_mpi = undefined;
        var q: c.mbedtls_ecp_point = undefined;
        for ([_]*c.mbedtls_mpi{ &d, &r, &s }) |m| c.mbedtls_mpi_init(m);
        defer for ([_]*c.mbedtls_mpi{ &d, &r, &s }) |m| c.mbedtls_mpi_free(m);
        c.mbedtls_ecp_point_init(&q);
        defer c.mbedtls_ecp_point_free(&q);
        try testing.expectEqual(0, mbedtls_ecdh_gen_public(&grp, &d, &q, testRng, &prng));

        for ([_]usize{ 20, 32, 48, 64 }) |hash_len| {
            var hash: [64]u8 = undefined;
            prng.fill(&hash);
            try testing.expectEqual(0, mbedtls_ecdsa_sign(&grp, &r, &s, &d, &hash, hash_len, testRng, &prng));
            try testing.expectEqual(0, mbedtls_ecdsa_verify(&grp, &hash, hash_len, &q, &r, &s));
            hash[0] ^= 1;
            try testing.expectEqual(verify_failed, mbedtls_ecdsa_verify(&grp, &hash, hash_len, &q, &r, &s));
        }
        try testing.expectEqual(0, c.mbedtls_mpi_lset(&s, 0));
        var hash: [32]u8 = @splat(1);
        try testing.expectEqual(verify_failed, mbedtls_ecdsa_verify(&grp, &hash, hash.len, &q, &r, &s));
    }
}

test "ECDH secrets match Mbed TLS's generic multiplication" {
    var prng = std.Random.DefaultPrng.init(3);
    for ([_]c.mbedtls_ecp_group_id{ c.MBEDTLS_ECP_DP_SECP256R1, c.MBEDTLS_ECP_DP_SECP384R1, c.MBEDTLS_ECP_DP_CURVE25519 }) |id| {
        var grp: c.mbedtls_ecp_group = undefined;
        c.mbedtls_ecp_group_init(&grp);
        defer c.mbedtls_ecp_group_free(&grp);
        try testing.expectEqual(0, c.mbedtls_ecp_group_load(&grp, id));

        var d_a: c.mbedtls_mpi = undefined;
        var d_b: c.mbedtls_mpi = undefined;
        var z: c.mbedtls_mpi = undefined;
        for ([_]*c.mbedtls_mpi{ &d_a, &d_b, &z }) |m| c.mbedtls_mpi_init(m);
        defer for ([_]*c.mbedtls_mpi{ &d_a, &d_b, &z }) |m| c.mbedtls_mpi_free(m);
        var q_a: c.mbedtls_ecp_point = undefined;
        var q_b: c.mbedtls_ecp_point = undefined;
        var reference: c.mbedtls_ecp_point = undefined;
        for ([_]*c.mbedtls_ecp_point{ &q_a, &q_b, &reference }) |q| c.mbedtls_ecp_point_init(q);
        defer for ([_]*c.mbedtls_ecp_point{ &q_a, &q_b, &reference }) |q| c.mbedtls_ecp_point_free(q);

        try testing.expectEqual(0, mbedtls_ecdh_gen_public(&grp, &d_a, &q_a, testRng, &prng));
        try testing.expectEqual(0, mbedtls_ecdh_gen_public(&grp, &d_b, &q_b, testRng, &prng));
        try testing.expectEqual(0, mbedtls_ecdh_compute_shared(&grp, &z, &q_b, &d_a, null, null));
        try testing.expectEqual(0, c.mbedtls_ecp_mul(&grp, &reference, &d_a, &q_b, testRng, &prng));
        var expected: [48]u8 = undefined;
        var actual: [48]u8 = undefined;
        const len = (grp.pbits + 7) / 8;
        if (id == c.MBEDTLS_ECP_DP_CURVE25519) {
            var written: usize = 0;
            try testing.expectEqual(0, c.mbedtls_ecp_point_write_binary(&grp, &reference, c.MBEDTLS_ECP_PF_UNCOMPRESSED, &written, &expected, expected.len));
            try testing.expectEqual(0, c.mbedtls_mpi_write_binary_le(&z, &actual, len));
        } else {
            var sec1: [97]u8 = undefined;
            var written: usize = 0;
            try testing.expectEqual(0, c.mbedtls_ecp_point_write_binary(&grp, &reference, c.MBEDTLS_ECP_PF_UNCOMPRESSED, &written, &sec1, sec1.len));
            @memcpy(expected[0..len], sec1[1..][0..len]);
            try testing.expectEqual(0, c.mbedtls_mpi_write_binary(&z, &actual, len));
        }
        try testing.expectEqualSlices(u8, expected[0..len], actual[0..len]);
    }
}

test "X25519 matches RFC 7748 section 6.1" {
    var grp: c.mbedtls_ecp_group = undefined;
    c.mbedtls_ecp_group_init(&grp);
    defer c.mbedtls_ecp_group_free(&grp);
    try testing.expectEqual(0, c.mbedtls_ecp_group_load(&grp, c.MBEDTLS_ECP_DP_CURVE25519));

    var alice: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&alice, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    var bob_public: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&bob_public, "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    var shared: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&shared, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    var d: c.mbedtls_mpi = undefined;
    var z: c.mbedtls_mpi = undefined;
    c.mbedtls_mpi_init(&d);
    defer c.mbedtls_mpi_free(&d);
    c.mbedtls_mpi_init(&z);
    defer c.mbedtls_mpi_free(&z);
    var q: c.mbedtls_ecp_point = undefined;
    c.mbedtls_ecp_point_init(&q);
    defer c.mbedtls_ecp_point_free(&q);
    try testing.expectEqual(0, c.mbedtls_mpi_read_binary_le(&d, &alice, alice.len));
    try testing.expectEqual(0, c.mbedtls_ecp_point_read_binary(&grp, &q, &bob_public, bob_public.len));
    try testing.expectEqual(0, mbedtls_ecdh_compute_shared(&grp, &z, &q, &d, null, null));
    var actual: [32]u8 = undefined;
    try testing.expectEqual(0, c.mbedtls_mpi_write_binary_le(&z, &actual, actual.len));
    try testing.expectEqualSlices(u8, &shared, &actual);
}

fn crossCheckEcdsa(comptime Ecdsa: type, id: c.mbedtls_ecp_group_id) !void {
    const Hash = Ecdsa.Hash;
    const len = Ecdsa.Curve.Fe.encoded_length;
    var prng = std.Random.DefaultPrng.init(4);
    var grp: c.mbedtls_ecp_group = undefined;
    c.mbedtls_ecp_group_init(&grp);
    defer c.mbedtls_ecp_group_free(&grp);
    try testing.expectEqual(0, c.mbedtls_ecp_group_load(&grp, id));

    var seed: [len]u8 = undefined;
    prng.fill(&seed);
    const key = try Ecdsa.KeyPair.generateDeterministic(seed);
    var d: c.mbedtls_mpi = undefined;
    var r: c.mbedtls_mpi = undefined;
    var s_mpi: c.mbedtls_mpi = undefined;
    for ([_]*c.mbedtls_mpi{ &d, &r, &s_mpi }) |m| c.mbedtls_mpi_init(m);
    defer for ([_]*c.mbedtls_mpi{ &d, &r, &s_mpi }) |m| c.mbedtls_mpi_free(m);
    var q: c.mbedtls_ecp_point = undefined;
    c.mbedtls_ecp_point_init(&q);
    defer c.mbedtls_ecp_point_free(&q);
    const secret = key.secret_key.toBytes();
    try testing.expectEqual(0, c.mbedtls_mpi_read_binary(&d, &secret, secret.len));
    const public = key.public_key.toUncompressedSec1();
    try testing.expectEqual(0, c.mbedtls_ecp_point_read_binary(&grp, &q, &public, public.len));

    const message = "rtc-zig cross-check";
    var hash: [Hash.digest_length]u8 = undefined;
    Hash.hash(message, &hash, .{});

    // Zig's ECDSA signs; this verifies.
    const signature = try key.sign(message, null);
    try testing.expectEqual(0, c.mbedtls_mpi_read_binary(&r, &signature.r, len));
    try testing.expectEqual(0, c.mbedtls_mpi_read_binary(&s_mpi, &signature.s, len));
    try testing.expectEqual(0, mbedtls_ecdsa_verify(&grp, &hash, hash.len, &q, &r, &s_mpi));

    // This signs; Zig's ECDSA verifies.
    try testing.expectEqual(0, mbedtls_ecdsa_sign(&grp, &r, &s_mpi, &d, &hash, hash.len, testRng, &prng));
    var ours: Ecdsa.Signature = undefined;
    try testing.expectEqual(0, c.mbedtls_mpi_write_binary(&r, &ours.r, len));
    try testing.expectEqual(0, c.mbedtls_mpi_write_binary(&s_mpi, &ours.s, len));
    try ours.verify(message, key.public_key);
}

test "ECDSA interoperates with Zig's standard library" {
    try crossCheckEcdsa(std.crypto.sign.ecdsa.EcdsaP256Sha256, c.MBEDTLS_ECP_DP_SECP256R1);
    try crossCheckEcdsa(std.crypto.sign.ecdsa.EcdsaP384Sha384, c.MBEDTLS_ECP_DP_SECP384R1);
}
