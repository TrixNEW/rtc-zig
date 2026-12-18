//! DTLS 1.2 (RFC 6347) over Mbed TLS, driven Sans-I/O: datagrams, time, and
//! randomness come from the caller, and records go to a queue or straight
//! into a caller buffer. Peers authenticate by certificate fingerprint
//! (RFC 8122); certificates are self-signed and chains are not consulted.

const std = @import("std");
const c = @import("mbedtls");
const net = @import("net.zig");
const sdp = @import("sdp.zig");

const ms = std.time.ns_per_ms;

pub const Error = error{ DtlsFailure, OutOfMemory };

pub const Role = enum { client, server };

pub const CipherPreference = enum {
    /// AES-GCM first: fastest where the CPU has AES instructions.
    aes_gcm,
    /// ChaCha20-Poly1305 first: faster on CPUs without them.
    chacha20,
};

/// ECDHE-RSA stays for peers with RSA certificates.
const aes_first = [_]c_int{
    c.MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    c.MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    c.MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    c.MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    c.MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    c.MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    0,
};

const chacha_first = [_]c_int{
    c.MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    c.MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    c.MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    c.MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    c.MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    c.MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    0,
};

/// Offered only because some peers, Pion among them, fail the handshake
/// unless use_srtp is negotiated. Nothing is ever protected with SRTP.
const srtp_profiles = [_]c.mbedtls_ssl_srtp_profile{
    c.MBEDTLS_TLS_SRTP_AES128_CM_HMAC_SHA1_80,
    c.MBEDTLS_TLS_SRTP_AES128_CM_HMAC_SHA1_32,
    c.MBEDTLS_TLS_SRTP_UNSET,
};

const Account = opaque {};
extern fn rtc_mbedtls_live_bytes() usize;
extern fn rtc_mbedtls_set_limit(bytes: usize) void;
extern fn rtc_mbedtls_account(maximum: usize) ?*Account;
extern fn rtc_mbedtls_release(a: *Account) void;
extern fn rtc_mbedtls_swap(a: ?*Account) ?*Account;

/// Caps live Mbed TLS payload bytes across the process. Defaults to 1 GiB.
/// Reducing it leaves existing allocations intact.
pub fn setNativeMemoryLimit(bytes: usize) void {
    rtc_mbedtls_set_limit(bytes);
}

/// Bytes Mbed TLS holds across the whole process. It allocates from libc
/// rather than a peer's allocator, so this is the only view of that memory.
pub fn nativeAllocatedBytes() usize {
    return rtc_mbedtls_live_bytes();
}

fn rng(context: ?*anyopaque, output: [*c]u8, len: usize) callconv(.c) c_int {
    const random: *const std.Random = @ptrCast(@alignCast(context.?));
    random.bytes(output[0..len]);
    return 0;
}

/// An ECDSA P-256 identity. Immutable once created, so one certificate can
/// back many sessions, including sessions on different threads.
pub const Certificate = struct {
    key: c.mbedtls_pk_context,
    crt: c.mbedtls_x509_crt,
    fingerprint: sdp.Fingerprint,

    /// Generates a fresh key and self-signed certificate. `random` must be a
    /// cryptographically secure generator.
    pub fn generate(certificate: *Certificate, random: std.Random) Error!void {
        var r = random;
        c.mbedtls_pk_init(&certificate.key);
        c.mbedtls_x509_crt_init(&certificate.crt);
        errdefer certificate.deinit();

        try check(c.mbedtls_pk_setup(&certificate.key, c.mbedtls_pk_info_from_type(c.MBEDTLS_PK_ECKEY)));
        const keypair: *c.mbedtls_ecp_keypair = @ptrCast(@alignCast(certificate.key.private_pk_ctx));
        try check(c.mbedtls_ecp_gen_key(c.MBEDTLS_ECP_DP_SECP256R1, keypair, rng, &r));

        var writer: c.mbedtls_x509write_cert = undefined;
        c.mbedtls_x509write_crt_init(&writer);
        defer c.mbedtls_x509write_crt_free(&writer);
        c.mbedtls_x509write_crt_set_version(&writer, c.MBEDTLS_X509_CRT_VERSION_3);
        c.mbedtls_x509write_crt_set_md_alg(&writer, c.MBEDTLS_MD_SHA256);
        c.mbedtls_x509write_crt_set_subject_key(&writer, &certificate.key);
        c.mbedtls_x509write_crt_set_issuer_key(&writer, &certificate.key);
        try check(c.mbedtls_x509write_crt_set_subject_name(&writer, "CN=rtc-zig"));
        try check(c.mbedtls_x509write_crt_set_issuer_name(&writer, "CN=rtc-zig"));
        try check(c.mbedtls_x509write_crt_set_validity(&writer, "20250101000000", "20450101000000"));
        var serial: [8]u8 = undefined;
        r.bytes(&serial);
        serial[0] &= 0x7f;
        try check(c.mbedtls_x509write_crt_set_serial_raw(&writer, &serial, serial.len));

        var buffer: [1024]u8 = undefined;
        const written = c.mbedtls_x509write_crt_der(&writer, &buffer, buffer.len, rng, &r);
        if (written <= 0) return error.DtlsFailure;
        const len: usize = @intCast(written);
        try check(c.mbedtls_x509_crt_parse_der(&certificate.crt, buffer[buffer.len - len ..].ptr, len));
        certificate.fingerprint = .of(.@"sha-256", certificate.der());
    }

    /// Loads a certificate and its private key, both DER encoded, for reuse
    /// across restarts.
    pub fn load(certificate: *Certificate, cert_der: []const u8, key_der: []const u8, random: std.Random) Error!void {
        var r = random;
        c.mbedtls_pk_init(&certificate.key);
        c.mbedtls_x509_crt_init(&certificate.crt);
        errdefer certificate.deinit();
        try check(c.mbedtls_x509_crt_parse_der(&certificate.crt, cert_der.ptr, cert_der.len));
        try check(c.mbedtls_pk_parse_key(&certificate.key, key_der.ptr, key_der.len, null, 0, rng, &r));
        // Signing with an RSA key writes its blinding state, so one key could
        // not be shared across runtime threads; ECDSA signing writes nothing.
        if (c.mbedtls_pk_get_type(&certificate.key) != c.MBEDTLS_PK_ECKEY) return error.DtlsFailure;
        certificate.fingerprint = .of(.@"sha-256", certificate.der());
    }

    /// Writes the private key as DER into `buffer`, returning the used tail.
    /// The output is a secret; keep it out of logs.
    pub fn writeKey(certificate: *Certificate, buffer: []u8) Error![]u8 {
        const written = c.mbedtls_pk_write_key_der(&certificate.key, buffer.ptr, buffer.len);
        if (written <= 0) return error.DtlsFailure;
        return buffer[buffer.len - @as(usize, @intCast(written)) ..];
    }

    pub fn der(certificate: *const Certificate) []const u8 {
        return certificate.crt.raw.p[0..certificate.crt.raw.len];
    }

    pub fn deinit(certificate: *Certificate) void {
        c.mbedtls_x509_crt_free(&certificate.crt);
        c.mbedtls_pk_free(&certificate.key);
    }
};

fn check(ret: c_int) Error!void {
    if (ret == c.MBEDTLS_ERR_MPI_ALLOC_FAILED or ret == c.MBEDTLS_ERR_SSL_ALLOC_FAILED or
        ret == c.MBEDTLS_ERR_PK_ALLOC_FAILED or ret == c.MBEDTLS_ERR_X509_ALLOC_FAILED) return error.OutOfMemory;
    if (ret != 0) return error.DtlsFailure;
}

pub const State = enum { handshaking, connected, closed, failed };

/// Must not move once initialized: Mbed TLS keeps pointers into it.
pub const Session = struct {
    account: *Account,
    config: c.mbedtls_ssl_config,
    ssl: c.mbedtls_ssl_context,
    random: std.Random,
    role: Role,
    state: State = .handshaking,
    started: bool = false,

    expected: [4]sdp.Fingerprint = undefined,
    expected_count: u8 = 0,
    verified: bool = false,

    now: u64 = 0,
    intermediate_at: ?u64 = null,
    final_at: ?u64 = null,

    incoming: ?[]const u8 = null,
    /// Records go here when set, otherwise into `queue`.
    direct: ?[]u8 = null,
    direct_len: usize = 0,
    queue: net.Outbox = .init(32),
    allocator: std.mem.Allocator,

    pub fn init(
        s: *Session,
        allocator: std.mem.Allocator,
        certificate: *Certificate,
        role: Role,
        random: std.Random,
        mtu: u16,
    ) Error!void {
        s.* = .{
            .account = rtc_mbedtls_account(512 * 1024) orelse return error.OutOfMemory,
            .config = undefined,
            .ssl = undefined,
            .random = random,
            .role = role,
            .allocator = allocator,
        };
        const previous = rtc_mbedtls_swap(s.account);
        defer _ = rtc_mbedtls_swap(previous);
        c.mbedtls_ssl_config_init(&s.config);
        c.mbedtls_ssl_init(&s.ssl);
        errdefer s.deinit();

        const endpoint = if (role == .client) c.MBEDTLS_SSL_IS_CLIENT else c.MBEDTLS_SSL_IS_SERVER;
        try check(c.mbedtls_ssl_config_defaults(&s.config, endpoint, c.MBEDTLS_SSL_TRANSPORT_DATAGRAM, c.MBEDTLS_SSL_PRESET_DEFAULT));
        c.mbedtls_ssl_conf_ciphersuites(&s.config, &aes_first);
        // OPTIONAL rather than REQUIRED because there is no CA chain; `verify`
        // pins the fingerprint and the handshake is refused unless it ran.
        c.mbedtls_ssl_conf_authmode(&s.config, c.MBEDTLS_SSL_VERIFY_OPTIONAL);
        c.mbedtls_ssl_conf_verify(&s.config, verify, s);
        c.mbedtls_ssl_conf_rng(&s.config, rng, &s.random);
        c.mbedtls_ssl_conf_handshake_timeout(&s.config, 500, 8000);
        c.mbedtls_ssl_conf_read_timeout(&s.config, 0);
        try check(c.mbedtls_ssl_conf_own_cert(&s.config, &certificate.crt, &certificate.key));
        try check(c.mbedtls_ssl_conf_dtls_srtp_protection_profiles(&s.config, &srtp_profiles));

        try check(c.mbedtls_ssl_setup(&s.ssl, &s.config));
        c.mbedtls_ssl_set_bio(&s.ssl, s, send, recv, null);
        c.mbedtls_ssl_set_timer_cb(&s.ssl, s, setTimer, getTimer);
        c.mbedtls_ssl_set_mtu(&s.ssl, mtu);
    }

    pub fn deinit(s: *Session) void {
        defer rtc_mbedtls_release(s.account);
        c.mbedtls_ssl_free(&s.ssl);
        c.mbedtls_ssl_config_free(&s.config);
        s.queue.deinit(s.allocator);
    }

    /// Call before the handshake starts.
    pub fn preferCiphers(s: *Session, preference: CipherPreference) void {
        c.mbedtls_ssl_conf_ciphersuites(&s.config, switch (preference) {
            .aes_gcm => &aes_first,
            .chacha20 => &chacha_first,
        });
    }

    /// The negotiated cipher suite name, once connected.
    pub fn cipherSuite(s: *const Session) []const u8 {
        return std.mem.span(c.mbedtls_ssl_get_ciphersuite(&s.ssl) orelse return "");
    }

    /// The only identities accepted from the peer, taken from its SDP.
    pub fn expectFingerprints(s: *Session, fingerprints: []const sdp.Fingerprint) void {
        s.expected_count = @intCast(@min(fingerprints.len, s.expected.len));
        @memcpy(s.expected[0..s.expected_count], fingerprints[0..s.expected_count]);
    }

    fn verify(context: ?*anyopaque, crt: [*c]c.mbedtls_x509_crt, depth: c_int, flags: [*c]u32) callconv(.c) c_int {
        const s: *Session = @ptrCast(@alignCast(context.?));
        // Fingerprints identify the leaf certificate; anything above it is irrelevant.
        if (depth != 0) {
            flags.* = 0;
            return 0;
        }
        const raw = crt.*.raw.p[0..crt.*.raw.len];
        if (!cheapToVerify(&crt.*.pk)) return c.MBEDTLS_ERR_X509_FATAL_ERROR;
        for (s.expected[0..s.expected_count]) |*expected| {
            const actual = sdp.Fingerprint.of(expected.algorithm, raw);
            if (std.crypto.timing_safe.eql([64]u8, actual.digest, expected.digest) and actual.len == expected.len) {
                s.verified = true;
                flags.* = 0;
                return 0;
            }
        }
        // A positive value would be taken as success by the handshake.
        return c.MBEDTLS_ERR_X509_FATAL_ERROR;
    }

    /// The remote picks its own certificate, and an RSA signature check costs
    /// time growing with the modulus and public exponent, which Mbed TLS
    /// bounds only at 8192 bits each. Refused here, before any signature from
    /// the key is checked, so one handshake cannot stall the runtime thread.
    fn cheapToVerify(pk: *const c.mbedtls_pk_context) bool {
        if (c.mbedtls_pk_get_type(pk) != c.MBEDTLS_PK_RSA) return true;
        const rsa: *const c.mbedtls_rsa_context = @ptrCast(@alignCast(pk.private_pk_ctx orelse return false));
        return c.mbedtls_mpi_bitlen(&rsa.private_N) <= 4096 and c.mbedtls_mpi_bitlen(&rsa.private_E) <= 32;
    }

    fn send(context: ?*anyopaque, buffer: [*c]const u8, len: usize) callconv(.c) c_int {
        const s: *Session = @ptrCast(@alignCast(context.?));
        const bytes = buffer[0..len];
        if (s.direct) |out| {
            if (s.direct_len != 0 or len > out.len) return c.MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL;
            @memcpy(out[0..len], bytes);
            s.direct_len = len;
            return @intCast(len);
        }
        s.queue.push(s.allocator, 0, .{ .ip4 = .unspecified(0) }, bytes) catch return c.MBEDTLS_ERR_SSL_ALLOC_FAILED;
        return @intCast(len);
    }

    fn recv(context: ?*anyopaque, buffer: [*c]u8, len: usize) callconv(.c) c_int {
        const s: *Session = @ptrCast(@alignCast(context.?));
        const bytes = s.incoming orelse return c.MBEDTLS_ERR_SSL_WANT_READ;
        s.incoming = null;
        // A truncated datagram would silently corrupt the record layer.
        if (bytes.len > len) return c.MBEDTLS_ERR_SSL_WANT_READ;
        @memcpy(buffer[0..bytes.len], bytes);
        return @intCast(bytes.len);
    }

    fn setTimer(context: ?*anyopaque, intermediate_ms: u32, final_ms: u32) callconv(.c) void {
        const s: *Session = @ptrCast(@alignCast(context.?));
        if (final_ms == 0) {
            s.intermediate_at = null;
            s.final_at = null;
            return;
        }
        s.intermediate_at = s.now + @as(u64, intermediate_ms) * ms;
        s.final_at = s.now + @as(u64, final_ms) * ms;
    }

    fn getTimer(context: ?*anyopaque) callconv(.c) c_int {
        const s: *Session = @ptrCast(@alignCast(context.?));
        const final_at = s.final_at orelse return -1;
        if (s.now >= final_at) return 2;
        if (s.now >= s.intermediate_at.?) return 1;
        return 0;
    }

    /// Sends the first flight as client; a server waits for the ClientHello.
    pub fn start(s: *Session, now: u64) Error!void {
        if (s.started) return;
        s.started = true;
        s.now = now;
        if (s.role == .client) try s.advance();
    }

    fn advance(s: *Session) Error!void {
        if (s.state != .handshaking) return;
        const previous = rtc_mbedtls_swap(s.account);
        defer _ = rtc_mbedtls_swap(previous);
        const ret = c.mbedtls_ssl_handshake(&s.ssl);
        if (ret == c.MBEDTLS_ERR_SSL_WANT_READ or ret == c.MBEDTLS_ERR_SSL_WANT_WRITE) return;
        if (ret == c.MBEDTLS_ERR_SSL_ALLOC_FAILED) {
            s.state = .failed;
            return error.OutOfMemory;
        }
        // Unverified peers never reach the connected state.
        if (ret != 0 or !s.verified) {
            s.state = .failed;
            return error.DtlsFailure;
        }
        s.state = .connected;
    }

    pub fn isClientHello(datagram: []const u8) bool {
        return datagram.len >= 25 and datagram[0] == 22 and datagram[3] == 0 and datagram[4] == 0 and
            datagram[13] == 1 and std.mem.readInt(u16, datagram[11..13], .big) >= 12 and
            std.mem.readInt(u16, datagram[11..13], .big) <= datagram.len - 13;
    }

    /// Feeds one datagram. After this, call `read` until it returns null.
    pub fn feed(s: *Session, now: u64, datagram: []const u8) Error!void {
        s.now = now;
        const records = wholeRecords(datagram);
        if (records.len == 0) return;
        if (!s.started) {
            // A reused UDP mapping can deliver encrypted records from the previous
            // connection before ClientHello. They cannot start a DTLS session.
            if (s.role == .client or !isClientHello(records)) return;
            s.started = true;
        }
        s.incoming = records;
        if (s.state == .handshaking) try s.advance();
    }

    /// Trims a datagram to its complete records. Mbed TLS fails the whole
    /// session with an internal error when a datagram ends in a fragment
    /// shorter than a record header, which anyone able to spoof the peer's
    /// address could otherwise exploit; RFC 6347 says to drop such data.
    fn wholeRecords(datagram: []const u8) []const u8 {
        const header = 13;
        var at: usize = 0;
        while (datagram.len - at >= header) {
            const len = std.mem.readInt(u16, datagram[at + 11 ..][0..2], .big);
            if (datagram.len - at - header < len) break;
            at += header + len;
        }
        return datagram[0..at];
    }

    /// Decrypts the next application record of the fed datagram into `buffer`.
    pub fn read(s: *Session, buffer: []u8) Error!?[]u8 {
        if (s.state != .connected) {
            s.incoming = null;
            return null;
        }
        const previous = rtc_mbedtls_swap(s.account);
        defer _ = rtc_mbedtls_swap(previous);
        while (true) {
            const ret = c.mbedtls_ssl_read(&s.ssl, buffer.ptr, buffer.len);
            if (ret > 0) return buffer[0..@intCast(ret)];
            if (ret == 0 or ret == c.MBEDTLS_ERR_SSL_WANT_READ or ret == c.MBEDTLS_ERR_SSL_WANT_WRITE) {
                s.incoming = null;
                return null;
            }
            if (ret == c.MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
                s.state = .closed;
                return null;
            }
            // Retransmitted final flights from the peer are answered internally.
            if (ret == c.MBEDTLS_ERR_SSL_CLIENT_RECONNECT) continue;
            s.state = .failed;
            return error.DtlsFailure;
        }
    }

    pub fn timeout(s: *const Session) ?u64 {
        if (s.state != .handshaking or !s.started) return null;
        return s.final_at;
    }

    pub fn handleTimeout(s: *Session, now: u64) Error!void {
        s.now = now;
        const final_at = s.final_at orelse return;
        if (s.state == .handshaking and now >= final_at) try s.advance();
    }

    /// Largest plaintext that fits one record within the MTU.
    pub fn maxPayload(s: *Session) usize {
        const value = c.mbedtls_ssl_get_max_out_record_payload(&s.ssl);
        return if (value > 0) @intCast(value) else 0;
    }

    /// Encrypts `plaintext` as one record straight into `out`, returning the
    /// datagram length.
    pub fn write(s: *Session, plaintext: []const u8, out: []u8) Error!usize {
        if (s.state != .connected) return error.DtlsFailure;
        s.direct = out;
        s.direct_len = 0;
        defer s.direct = null;
        const previous = rtc_mbedtls_swap(s.account);
        defer _ = rtc_mbedtls_swap(previous);
        const ret = c.mbedtls_ssl_write(&s.ssl, plaintext.ptr, plaintext.len);
        if (ret < 0) {
            if (ret == c.MBEDTLS_ERR_SSL_ALLOC_FAILED) return error.OutOfMemory;
            return error.DtlsFailure;
        }
        std.debug.assert(@as(usize, @intCast(ret)) == plaintext.len);
        return s.direct_len;
    }

    /// Sends close_notify so the peer can tear down without waiting for
    /// consent to expire.
    pub fn close(s: *Session) void {
        const previous = rtc_mbedtls_swap(s.account);
        defer _ = rtc_mbedtls_swap(previous);
        if (s.state == .connected) _ = c.mbedtls_ssl_close_notify(&s.ssl);
        if (s.state == .handshaking or s.state == .connected) s.state = .closed;
    }
};

const testing = std.testing;

const Pair = struct {
    client: Session,
    server: Session,

    fn shuttle(from: *Session, to: *Session, now: u64, loss: ?*std.Random) !void {
        var buffer: [net.max_datagram]u8 = undefined;
        var plain: [net.max_datagram]u8 = undefined;
        while (from.queue.pop(&buffer)) |datagram| {
            if (loss) |r| if (r.boolean()) continue;
            try to.feed(now, datagram.data);
            while (try to.read(&plain)) |_| {}
        }
    }
};

fn handshake(pair: *Pair, loss: ?*std.Random) !u64 {
    var now: u64 = 0;
    try pair.client.start(now);
    try pair.server.start(now);
    while (now < 60 * std.time.ns_per_s) {
        try Pair.shuttle(&pair.client, &pair.server, now, loss);
        try Pair.shuttle(&pair.server, &pair.client, now, loss);
        if (pair.client.state != .handshaking and pair.server.state != .handshaking) return now;
        if (pair.client.queue.isEmpty() and pair.server.queue.isEmpty()) {
            now = @min(pair.client.timeout() orelse std.math.maxInt(u64), pair.server.timeout() orelse std.math.maxInt(u64));
            try pair.client.handleTimeout(now);
            try pair.server.handleTimeout(now);
        }
    }
    return error.Timeout;
}

test "handshake verifies fingerprints and carries data" {
    var prng = std.Random.DefaultPrng.init(7);
    var a: Certificate = undefined;
    try a.generate(prng.random());
    defer a.deinit();
    var b: Certificate = undefined;
    try b.generate(prng.random());
    defer b.deinit();

    var pair: Pair = undefined;
    try pair.client.init(testing.allocator, &a, .client, prng.random(), 1200);
    defer pair.client.deinit();
    try pair.server.init(testing.allocator, &b, .server, prng.random(), 1200);
    defer pair.server.deinit();
    pair.client.expectFingerprints(&.{b.fingerprint});
    pair.server.expectFingerprints(&.{a.fingerprint});

    var stale: [65]u8 = @splat(0);
    stale[0..5].* = .{ 23, 0xfe, 0xfd, 0, 1 };
    stale[12] = stale.len - 13;
    try pair.server.feed(0, &stale);
    try testing.expect(!pair.server.started);
    _ = try handshake(&pair, null);
    try testing.expectEqual(State.connected, pair.client.state);
    try testing.expectEqual(State.connected, pair.server.state);
    try testing.expect(pair.client.maxPayload() >= 1100);

    var record: [net.max_datagram]u8 = undefined;
    const len = try pair.client.write("hello", &record);
    try pair.server.feed(0, record[0..len]);
    var plain: [net.max_datagram]u8 = undefined;
    try testing.expectEqualStrings("hello", (try pair.server.read(&plain)).?);

    try pair.server.feed(0, record[0..len]);
    try testing.expect(try pair.server.read(&plain) == null);

    pair.client.close();
    var buffer: [net.max_datagram]u8 = undefined;
    const alert = pair.client.queue.pop(&buffer).?;
    try pair.server.feed(0, alert.data);
    try testing.expect(try pair.server.read(&plain) == null);
    try testing.expectEqual(State.closed, pair.server.state);
}

test "Mbed TLS memory is counted and fully released" {
    const before = nativeAllocatedBytes();
    {
        var prng = std.Random.DefaultPrng.init(9);
        var a: Certificate = undefined;
        try a.generate(prng.random());
        defer a.deinit();
        var pair: Pair = undefined;
        try pair.client.init(testing.allocator, &a, .client, prng.random(), 1200);
        defer pair.client.deinit();
        try pair.server.init(testing.allocator, &a, .server, prng.random(), 1200);
        defer pair.server.deinit();
        pair.client.expectFingerprints(&.{a.fingerprint});
        pair.server.expectFingerprints(&.{a.fingerprint});
        _ = try handshake(&pair, null);
        try testing.expect(nativeAllocatedBytes() > before);
    }
    try testing.expectEqual(before, nativeAllocatedBytes());
}

test "handshake survives loss" {
    var prng = std.Random.DefaultPrng.init(8);
    var a: Certificate = undefined;
    try a.generate(prng.random());
    defer a.deinit();

    var pair: Pair = undefined;
    try pair.client.init(testing.allocator, &a, .client, prng.random(), 1200);
    defer pair.client.deinit();
    try pair.server.init(testing.allocator, &a, .server, prng.random(), 1200);
    defer pair.server.deinit();
    pair.client.expectFingerprints(&.{a.fingerprint});
    pair.server.expectFingerprints(&.{a.fingerprint});

    var loss = prng.random();
    _ = try handshake(&pair, &loss);
    try testing.expectEqual(State.connected, pair.client.state);
    try testing.expectEqual(State.connected, pair.server.state);
}

test "rejects a peer with the wrong fingerprint" {
    var prng = std.Random.DefaultPrng.init(9);
    var a: Certificate = undefined;
    try a.generate(prng.random());
    defer a.deinit();
    var b: Certificate = undefined;
    try b.generate(prng.random());
    defer b.deinit();

    var pair: Pair = undefined;
    try pair.client.init(testing.allocator, &a, .client, prng.random(), 1200);
    defer pair.client.deinit();
    try pair.server.init(testing.allocator, &b, .server, prng.random(), 1200);
    defer pair.server.deinit();
    pair.client.expectFingerprints(&.{a.fingerprint});
    pair.server.expectFingerprints(&.{a.fingerprint});

    try testing.expectError(error.DtlsFailure, handshake(&pair, null));
    try testing.expectEqual(State.failed, pair.client.state);
}

test "certificate round trips through DER" {
    var prng = std.Random.DefaultPrng.init(10);
    var original: Certificate = undefined;
    try original.generate(prng.random());
    defer original.deinit();

    var key_buffer: [512]u8 = undefined;
    const key = try original.writeKey(&key_buffer);
    var loaded: Certificate = undefined;
    try loaded.load(original.der(), key, prng.random());
    defer loaded.deinit();
    try testing.expect(loaded.fingerprint.eql(&original.fingerprint));
}

test "handshakes complete on every ECDHE group" {
    var prng = std.Random.DefaultPrng.init(11);
    var a: Certificate = undefined;
    try a.generate(prng.random());
    defer a.deinit();

    for ([_]u16{ c.MBEDTLS_SSL_IANA_TLS_GROUP_X25519, c.MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1, c.MBEDTLS_SSL_IANA_TLS_GROUP_SECP384R1 }) |group| {
        // The server can only pick `group` for ECDHE. The client also lists
        // P-256, which TLS 1.2 requires for the P-256 certificate itself.
        const server_groups = [_]u16{ group, c.MBEDTLS_SSL_IANA_TLS_GROUP_NONE };
        const client_groups = [_]u16{ group, c.MBEDTLS_SSL_IANA_TLS_GROUP_SECP256R1, c.MBEDTLS_SSL_IANA_TLS_GROUP_NONE };
        var pair: Pair = undefined;
        try pair.client.init(testing.allocator, &a, .client, prng.random(), 1200);
        defer pair.client.deinit();
        try pair.server.init(testing.allocator, &a, .server, prng.random(), 1200);
        defer pair.server.deinit();
        c.mbedtls_ssl_conf_groups(&pair.client.config, &client_groups);
        c.mbedtls_ssl_conf_groups(&pair.server.config, &server_groups);
        pair.client.expectFingerprints(&.{a.fingerprint});
        pair.server.expectFingerprints(&.{a.fingerprint});
        _ = try handshake(&pair, null);
        try testing.expectEqual(State.connected, pair.client.state);
        try testing.expectEqual(State.connected, pair.server.state);
    }
}

test "refuses RSA keys that cost too much to verify" {
    const Case = struct { modulus_bytes: usize, exponent: []const u8, cheap: bool };
    const huge_exponent: [64]u8 = @splat(0xff);
    const cases = [_]Case{
        .{ .modulus_bytes = 512, .exponent = &.{ 1, 0, 1 }, .cheap = true },
        .{ .modulus_bytes = 1024, .exponent = &.{ 1, 0, 1 }, .cheap = false },
        .{ .modulus_bytes = 256, .exponent = &huge_exponent, .cheap = false },
    };
    var modulus: [1024]u8 = @splat(0xff);
    for (cases) |case| {
        var pk: c.mbedtls_pk_context = undefined;
        c.mbedtls_pk_init(&pk);
        defer c.mbedtls_pk_free(&pk);
        try check(c.mbedtls_pk_setup(&pk, c.mbedtls_pk_info_from_type(c.MBEDTLS_PK_RSA)));
        const rsa: *c.mbedtls_rsa_context = @ptrCast(@alignCast(pk.private_pk_ctx.?));
        try check(c.mbedtls_rsa_import_raw(rsa, &modulus, case.modulus_bytes, null, 0, null, 0, null, 0, case.exponent.ptr, case.exponent.len));
        try testing.expectEqual(case.cheap, Session.cheapToVerify(&pk));
    }
}
