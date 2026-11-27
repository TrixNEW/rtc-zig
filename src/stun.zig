//! STUN message encoding and decoding (RFC 8489), including the ICE (RFC 8445)
//! and TURN (RFC 8656) attributes. Parsing is zero-copy: a `Message` borrows
//! the datagram it was parsed from.

const std = @import("std");
const IpAddress = std.Io.net.IpAddress;
const HmacSha1 = std.crypto.auth.hmac.HmacSha1;

pub const magic_cookie: u32 = 0x2112A442;
pub const header_len = 20;
pub const integrity_len = 20;
const fingerprint_xor: u32 = 0x5354554e;

pub const TransactionId = [12]u8;

pub const Method = enum(u12) {
    binding = 0x001,
    allocate = 0x003,
    refresh = 0x004,
    send = 0x006,
    data = 0x007,
    create_permission = 0x008,
    channel_bind = 0x009,
    _,
};

pub const Class = enum(u2) {
    request = 0b00,
    indication = 0b01,
    success = 0b10,
    failure = 0b11,
};

pub const Attribute = enum(u16) {
    mapped_address = 0x0001,
    username = 0x0006,
    message_integrity = 0x0008,
    error_code = 0x0009,
    unknown_attributes = 0x000A,
    channel_number = 0x000C,
    lifetime = 0x000D,
    xor_peer_address = 0x0012,
    data = 0x0013,
    realm = 0x0014,
    nonce = 0x0015,
    xor_relayed_address = 0x0016,
    requested_address_family = 0x0017,
    requested_transport = 0x0019,
    xor_mapped_address = 0x0020,
    priority = 0x0024,
    use_candidate = 0x0025,
    software = 0x8022,
    fingerprint = 0x8028,
    ice_controlled = 0x8029,
    ice_controlling = 0x802A,
    _,
};

pub const ParseError = error{InvalidStunMessage};

/// Fields of interest from a parsed message. Slices borrow from `bytes`.
pub const Message = struct {
    bytes: []const u8,
    method: Method,
    class: Class,
    transaction_id: TransactionId,

    username: ?[]const u8 = null,
    realm: ?[]const u8 = null,
    nonce: ?[]const u8 = null,
    data: ?[]const u8 = null,
    mapped_address: ?IpAddress = null,
    xor_mapped_address: ?IpAddress = null,
    xor_relayed_address: ?IpAddress = null,
    xor_peer_address: ?IpAddress = null,
    error_code: ?u16 = null,
    lifetime: ?u32 = null,
    channel_number: ?u16 = null,
    priority: ?u32 = null,
    use_candidate: bool = false,
    ice_controlling: ?u64 = null,
    ice_controlled: ?u64 = null,
    /// Comprehension-required attributes this parser does not understand.
    unknown_required: bool = false,
    /// Offset of the MESSAGE-INTEGRITY attribute header.
    integrity_offset: ?usize = null,
    has_fingerprint: bool = false,

    /// Checks the HMAC-SHA1 MESSAGE-INTEGRITY. `key` is the ICE password, or the
    /// long-term key from `longTermKey`. Messages without the attribute fail.
    pub fn verifyIntegrity(m: *const Message, key: []const u8) bool {
        const offset = m.integrity_offset orelse return false;
        const expected = m.bytes[offset + 4 ..][0..integrity_len];

        var length: [2]u8 = undefined;
        std.mem.writeInt(u16, &length, @intCast(offset + 4 + integrity_len - header_len), .big);

        var mac: [integrity_len]u8 = undefined;
        var hmac = HmacSha1.init(key);
        hmac.update(m.bytes[0..2]);
        hmac.update(&length);
        hmac.update(m.bytes[4..offset]);
        hmac.final(&mac);
        return std.crypto.timing_safe.eql([integrity_len]u8, mac, expected.*);
    }
};

/// Cheap check for RFC 7983 demultiplexing: the first byte of a STUN message is 0-3
/// and the magic cookie sits at offset 4.
pub fn isStun(bytes: []const u8) bool {
    return bytes.len >= header_len and
        bytes[0] < 4 and
        std.mem.readInt(u32, bytes[4..8], .big) == magic_cookie;
}

pub fn parse(bytes: []const u8) ParseError!Message {
    if (!isStun(bytes)) return error.InvalidStunMessage;

    const message_type = std.mem.readInt(u16, bytes[0..2], .big);
    const length = std.mem.readInt(u16, bytes[2..4], .big);
    if (length % 4 != 0 or header_len + length != bytes.len) return error.InvalidStunMessage;

    var m: Message = .{
        .bytes = bytes,
        .method = @fromBackingInt(@intCast(((message_type & 0x3E00) >> 2) | ((message_type & 0x00E0) >> 1) | (message_type & 0x000F))),
        .class = @fromBackingInt(@intCast(((message_type >> 7) & 0b10) | ((message_type >> 4) & 0b01))),
        .transaction_id = bytes[8..20].*,
    };

    var offset: usize = header_len;
    while (offset < bytes.len) {
        if (bytes.len - offset < 4) return error.InvalidStunMessage;
        const kind: Attribute = @fromBackingInt(@intCast(std.mem.readInt(u16, bytes[offset..][0..2], .big)));
        const value_len = std.mem.readInt(u16, bytes[offset + 2 ..][0..2], .big);
        const value_start = offset + 4;
        const padded = std.mem.alignForward(usize, value_len, 4);
        if (bytes.len - value_start < padded) return error.InvalidStunMessage;
        const value = bytes[value_start..][0..value_len];

        if (m.has_fingerprint) return error.InvalidStunMessage;
        if (kind == .fingerprint) {
            if (value_len != 4) return error.InvalidStunMessage;
            var crc = std.hash.Crc32.init();
            crc.update(bytes[0..2]);
            var adjusted: [2]u8 = undefined;
            std.mem.writeInt(u16, &adjusted, @intCast(offset + 8 - header_len), .big);
            crc.update(&adjusted);
            crc.update(bytes[4..offset]);
            if (crc.final() ^ fingerprint_xor != std.mem.readInt(u32, value[0..4], .big))
                return error.InvalidStunMessage;
            m.has_fingerprint = true;
        } else if (m.integrity_offset != null) {
            // RFC 8489 section 14.5: everything after MESSAGE-INTEGRITY except FINGERPRINT is ignored.
        } else {
            try readAttribute(&m, kind, value, offset);
        }

        offset = value_start + padded;
    }
    return m;
}

fn readAttribute(m: *Message, kind: Attribute, value: []const u8, offset: usize) ParseError!void {
    switch (kind) {
        .message_integrity => {
            if (value.len != integrity_len) return error.InvalidStunMessage;
            m.integrity_offset = offset;
        },
        .username => m.username = value,
        .realm => m.realm = value,
        .nonce => m.nonce = value,
        .data => m.data = value,
        .mapped_address => m.mapped_address = try decodeAddress(value, null),
        .xor_mapped_address => m.xor_mapped_address = try decodeAddress(value, &m.transaction_id),
        .xor_relayed_address => m.xor_relayed_address = try decodeAddress(value, &m.transaction_id),
        .xor_peer_address => m.xor_peer_address = try decodeAddress(value, &m.transaction_id),
        .error_code => {
            if (value.len < 4 or value[2] > 6 or value[3] > 99) return error.InvalidStunMessage;
            m.error_code = @as(u16, value[2]) * 100 + value[3];
        },
        .lifetime => m.lifetime = try readU32(value),
        .priority => m.priority = try readU32(value),
        .channel_number => {
            if (value.len != 4) return error.InvalidStunMessage;
            m.channel_number = std.mem.readInt(u16, value[0..2], .big);
        },
        .use_candidate => m.use_candidate = true,
        .ice_controlling => m.ice_controlling = try readU64(value),
        .ice_controlled => m.ice_controlled = try readU64(value),
        else => if (@backingInt(kind) < 0x8000) {
            m.unknown_required = true;
        },
    }
}

fn readU32(value: []const u8) ParseError!u32 {
    if (value.len != 4) return error.InvalidStunMessage;
    return std.mem.readInt(u32, value[0..4], .big);
}

fn readU64(value: []const u8) ParseError!u64 {
    if (value.len != 8) return error.InvalidStunMessage;
    return std.mem.readInt(u64, value[0..8], .big);
}

fn decodeAddress(value: []const u8, xor: ?*const TransactionId) ParseError!IpAddress {
    if (value.len < 4) return error.InvalidStunMessage;
    const port_mask: u16 = if (xor != null) @truncate(magic_cookie >> 16) else 0;
    const port = std.mem.readInt(u16, value[2..4], .big) ^ port_mask;

    var mask: [16]u8 = @splat(0);
    if (xor) |id| {
        std.mem.writeInt(u32, mask[0..4], magic_cookie, .big);
        mask[4..].* = id.*;
    }

    switch (value[1]) {
        0x01 => {
            if (value.len != 8) return error.InvalidStunMessage;
            var bytes: [4]u8 = value[4..8].*;
            for (&bytes, mask[0..4]) |*b, k| b.* ^= k;
            return .{ .ip4 = .{ .bytes = bytes, .port = port } };
        },
        0x02 => {
            if (value.len != 20) return error.InvalidStunMessage;
            var bytes: [16]u8 = value[4..20].*;
            for (&bytes, mask) |*b, k| b.* ^= k;
            return .{ .ip6 = .{ .bytes = bytes, .port = port } };
        },
        else => return error.InvalidStunMessage,
    }
}

/// Long-term credential key (RFC 8489 section 9.2.2). Passwords are used as
/// given; SASLprep/OpaqueString normalization is the caller's concern.
pub fn longTermKey(username: []const u8, realm: []const u8, password: []const u8) [16]u8 {
    var md5 = std.crypto.hash.Md5.init(.{});
    md5.update(username);
    md5.update(":");
    md5.update(realm);
    md5.update(":");
    md5.update(password);
    var key: [16]u8 = undefined;
    md5.final(&key);
    return key;
}

/// Writes a message into a caller-provided buffer.
pub const Builder = struct {
    buffer: []u8,
    len: usize,

    pub const Error = error{NoSpaceLeft};

    pub fn init(buffer: []u8, method: Method, class: Class, transaction_id: *const TransactionId) Error!Builder {
        if (buffer.len < header_len) return error.NoSpaceLeft;
        const m: u16 = @backingInt(method);
        const c: u16 = @backingInt(class);
        const message_type = ((m & 0x0F80) << 2) | ((m & 0x0070) << 1) | (m & 0x000F) |
            ((c & 0b10) << 7) | ((c & 0b01) << 4);

        std.mem.writeInt(u16, buffer[0..2], message_type, .big);
        std.mem.writeInt(u32, buffer[4..8], magic_cookie, .big);
        buffer[8..20].* = transaction_id.*;
        var b: Builder = .{ .buffer = buffer, .len = header_len };
        b.setLength();
        return b;
    }

    pub fn finish(b: *const Builder) []u8 {
        return b.buffer[0..b.len];
    }

    fn setLength(b: *Builder) void {
        std.mem.writeInt(u16, b.buffer[2..4], @intCast(b.len - header_len), .big);
    }

    fn reserve(b: *Builder, kind: Attribute, value_len: usize) Error![]u8 {
        const padded = std.mem.alignForward(usize, value_len, 4);
        if (value_len > std.math.maxInt(u16) or b.buffer.len - b.len < 4 + padded) return error.NoSpaceLeft;

        const at = b.buffer[b.len..];
        std.mem.writeInt(u16, at[0..2], @backingInt(kind), .big);
        std.mem.writeInt(u16, at[2..4], @intCast(value_len), .big);
        @memset(at[4 + value_len .. 4 + padded], 0);
        b.len += 4 + padded;
        b.setLength();
        return at[4..][0..value_len];
    }

    pub fn add(b: *Builder, kind: Attribute, value: []const u8) Error!void {
        @memcpy(try b.reserve(kind, value.len), value);
    }

    pub fn addFlag(b: *Builder, kind: Attribute) Error!void {
        _ = try b.reserve(kind, 0);
    }

    pub fn addU32(b: *Builder, kind: Attribute, value: u32) Error!void {
        std.mem.writeInt(u32, (try b.reserve(kind, 4))[0..4], value, .big);
    }

    pub fn addU64(b: *Builder, kind: Attribute, value: u64) Error!void {
        std.mem.writeInt(u64, (try b.reserve(kind, 8))[0..8], value, .big);
    }

    pub fn addXorAddress(b: *Builder, kind: Attribute, address: IpAddress) Error!void {
        var mask: [16]u8 = undefined;
        std.mem.writeInt(u32, mask[0..4], magic_cookie, .big);
        mask[4..].* = b.buffer[8..20].*;
        const port = address.getPort() ^ @as(u16, @truncate(magic_cookie >> 16));

        switch (address) {
            .ip4 => |ip| {
                const value = try b.reserve(kind, 8);
                value[0..2].* = .{ 0, 0x01 };
                std.mem.writeInt(u16, value[2..4], port, .big);
                for (value[4..8], ip.bytes, mask[0..4]) |*v, a, k| v.* = a ^ k;
            },
            .ip6 => |ip| {
                const value = try b.reserve(kind, 20);
                value[0..2].* = .{ 0, 0x02 };
                std.mem.writeInt(u16, value[2..4], port, .big);
                for (value[4..20], ip.bytes, mask) |*v, a, k| v.* = a ^ k;
            },
        }
    }

    pub fn addErrorCode(b: *Builder, code: u16, reason: []const u8) Error!void {
        const value = try b.reserve(.error_code, 4 + reason.len);
        value[0..4].* = .{ 0, 0, @intCast(code / 100), @intCast(code % 100) };
        @memcpy(value[4..], reason);
    }

    pub fn addIntegrity(b: *Builder, key: []const u8) Error!void {
        const value = try b.reserve(.message_integrity, integrity_len);
        HmacSha1.create(value[0..integrity_len], b.buffer[0 .. b.len - 4 - integrity_len], key);
    }

    pub fn addFingerprint(b: *Builder) Error!void {
        const value = try b.reserve(.fingerprint, 4);
        const crc = std.hash.Crc32.hash(b.buffer[0 .. b.len - 8]);
        std.mem.writeInt(u32, value[0..4], crc ^ fingerprint_xor, .big);
    }
};

const testing = std.testing;

fn hex(comptime text: []const u8) [text.len / 2]u8 {
    @setEvalBranchQuota(100_000);
    var out: [text.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, text) catch unreachable;
    return out;
}

const rfc5769_password = "VOkJxbRl1RmTxUk/WvJxBt";
const rfc5769_id = hex("b7e7a701bc34d686fa87dfae");

test "RFC 5769 sample request" {
    const request = hex("000100582112a442b7e7a701bc34d686fa87dfae" ++
        "802200105354554e207465737420636c69656e74" ++
        "002400046e0001ff80290008932ff9b151263b36" ++
        "000600096576746a3a68367659202020" ++
        "000800149aeaa70cbfd8cb56781ef2b5b2d3f249c1b571a2" ++
        "80280004e57a3bcf");

    const m = try parse(&request);
    try testing.expectEqual(Method.binding, m.method);
    try testing.expectEqual(Class.request, m.class);
    try testing.expectEqualStrings("evtj:h6vY", m.username.?);
    try testing.expectEqual(@as(u32, 0x6e0001ff), m.priority.?);
    try testing.expectEqual(@as(u64, 0x932ff9b151263b36), m.ice_controlled.?);
    try testing.expect(m.has_fingerprint);
    try testing.expect(m.verifyIntegrity(rfc5769_password));
    try testing.expect(!m.verifyIntegrity("wrong"));

    // SOFTWARE is padded with spaces in the vector, so rebuild with the same padding bytes.
    var buffer: [256]u8 = undefined;
    var b = try Builder.init(&buffer, .binding, .request, &rfc5769_id);
    try b.add(.software, "STUN test client");
    try b.addU32(.priority, 0x6e0001ff);
    try b.addU64(.ice_controlled, 0x932ff9b151263b36);
    try b.add(.username, "evtj:h6vY");
    b.buffer[b.len - 3 ..][0..3].* = "   ".*;
    try b.addIntegrity(rfc5769_password);
    try b.addFingerprint();
    try testing.expectEqualSlices(u8, &request, b.finish());
}

test "RFC 5769 IPv4 and IPv6 responses" {
    const v4 = hex("0101003c2112a442b7e7a701bc34d686fa87dfae" ++
        "8022000b7465737420766563746f7220" ++
        "002000080001a147e112a643" ++
        "000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7" ++
        "80280004c07d4c96");
    const m4 = try parse(&v4);
    try testing.expectEqual(Class.success, m4.class);
    try testing.expect(m4.verifyIntegrity(rfc5769_password));
    const expected4 = try IpAddress.parse("192.0.2.1", 32853);
    try testing.expect(m4.xor_mapped_address.?.eql(&expected4));

    const v6 = hex("010100482112a442b7e7a701bc34d686fa87dfae" ++
        "8022000b7465737420766563746f7220" ++
        "002000140002a1470113a9faa5d3f179bc25f4b5bed2b9d9" ++
        "00080014a382954e4be67bf11784c97c8292c275bfe3ed41" ++
        "80280004c8fb0b4c");
    const m6 = try parse(&v6);
    try testing.expect(m6.verifyIntegrity(rfc5769_password));
    const expected6 = try IpAddress.parse("2001:db8:1234:5678:11:2233:4455:6677", 32853);
    try testing.expect(m6.xor_mapped_address.?.eql(&expected6));

    var buffer: [256]u8 = undefined;
    var b = try Builder.init(&buffer, .binding, .success, &rfc5769_id);
    try b.add(.software, "test vector");
    b.buffer[b.len - 1] = ' ';
    try b.addXorAddress(.xor_mapped_address, expected6);
    try b.addIntegrity(rfc5769_password);
    try b.addFingerprint();
    try testing.expectEqualSlices(u8, &v6, b.finish());
}

test "RFC 5769 long-term authentication" {
    const request = hex("000100602112a44278ad3433c6ad72c029da412e" ++
        "00060012e3839ee38388e383aae38383e382afe382b90000" ++
        "0015001c662f2f3439396b393534643" ++ "64f4c33346f4c39465354767936347341" ++
        "0014000b6578616d706c652e6f726700" ++
        "00080014f67024656dd64a3e02b8e0712e85c9a28ca89666");

    const m = try parse(&request);
    try testing.expectEqualStrings("example.org", m.realm.?);
    try testing.expectEqualStrings("f//499k954d6OL34oL9FSTvy64sA", m.nonce.?);
    const key = longTermKey(m.username.?, m.realm.?, "TheMatrIX");
    try testing.expect(m.verifyIntegrity(&key));
}

test "rejects malformed messages" {
    var buffer: [128]u8 = undefined;
    var b = try Builder.init(&buffer, .binding, .request, &rfc5769_id);
    try b.add(.username, "abc");
    try b.addFingerprint();
    const good = b.finish();
    _ = try parse(good);

    for (0..good.len) |i| {
        try testing.expectError(error.InvalidStunMessage, parse(good[0..i]));
    }

    var corrupt = buffer;
    corrupt[25] ^= 1;
    try testing.expectError(error.InvalidStunMessage, parse(corrupt[0..good.len]));

    var bad_length = buffer;
    std.mem.writeInt(u16, bad_length[22..24], 200, .big);
    try testing.expectError(error.InvalidStunMessage, parse(bad_length[0..good.len]));
}
