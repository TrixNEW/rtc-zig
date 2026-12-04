//! SCTP packet and chunk encoding (RFC 9260 section 3, RFC 3758, RFC 6525,
//! RFC 8260).

const std = @import("std");

pub const common_header_len = 12;
pub const data_header_len = 16;
pub const idata_header_len = 20;

const Crc32c = std.hash.crc.@"CRC-32/ISCSI";

pub const Type = enum(u8) {
    data = 0,
    init = 1,
    init_ack = 2,
    sack = 3,
    heartbeat = 4,
    heartbeat_ack = 5,
    abort = 6,
    shutdown = 7,
    shutdown_ack = 8,
    @"error" = 9,
    cookie_echo = 10,
    cookie_ack = 11,
    shutdown_complete = 14,
    idata = 64,
    reconfig = 130,
    forward_tsn = 192,
    iforward_tsn = 194,
    _,
};

pub const Parameter = enum(u16) {
    heartbeat_info = 1,
    state_cookie = 7,
    unrecognized = 8,
    outgoing_reset = 13,
    incoming_reset = 14,
    reconfig_response = 16,
    zero_checksum_acceptable = 0x8001,
    supported_extensions = 0x8008,
    forward_tsn_supported = 0xC000,
    _,
};

pub const ReconfigResult = enum(u32) {
    success_nothing = 0,
    success_performed = 1,
    denied = 2,
    wrong_ssn = 3,
    in_progress_request = 4,
    bad_sequence = 5,
    in_progress = 6,
    _,
};

pub const DataFlags = packed struct(u8) {
    end: bool = false,
    begin: bool = false,
    unordered: bool = false,
    immediate: bool = false,
    _: u4 = 0,
};

/// TSN, SSN, and request sequence comparisons in serial number arithmetic (RFC 1982).
pub fn before(a: anytype, b: @TypeOf(a)) bool {
    const Signed = @Int(.signed, @bitSizeOf(@TypeOf(a)));
    return @as(Signed, @bitCast(a -% b)) < 0;
}

pub fn atOrBefore(a: anytype, b: @TypeOf(a)) bool {
    return a == b or before(a, b);
}

/// Error detection method of SCTP over DTLS, whose record MACs make the
/// CRC32c redundant (RFC 9653 section 5).
pub const dtls_error_detection: u32 = 1;

pub fn checksum(packet: []const u8) u32 {
    var crc = Crc32c.init();
    crc.update(packet[0..8]);
    crc.update(&.{ 0, 0, 0, 0 });
    crc.update(packet[12..]);
    return crc.final();
}

pub const Header = struct {
    source_port: u16,
    destination_port: u16,
    verification_tag: u32,
};

pub const ParseError = error{InvalidPacket};

/// Validates the common header and checksum, returning the header and the
/// chunk area. With `accept_zero`, a zero checksum is not verified (RFC 9653).
pub fn parsePacket(packet: []const u8, accept_zero: bool) ParseError!struct { Header, []const u8 } {
    if (packet.len < common_header_len + 4) return error.InvalidPacket;
    const sum = std.mem.readInt(u32, packet[8..12], .little);
    if (!(accept_zero and sum == 0) and sum != checksum(packet)) return error.InvalidPacket;
    return .{ .{
        .source_port = std.mem.readInt(u16, packet[0..2], .big),
        .destination_port = std.mem.readInt(u16, packet[2..4], .big),
        .verification_tag = std.mem.readInt(u32, packet[4..8], .big),
    }, packet[common_header_len..] };
}

pub const Chunk = struct {
    type: Type,
    flags: u8,
    value: []const u8,
};

pub const Iterator = struct {
    bytes: []const u8,

    pub fn next(it: *Iterator) ParseError!?Chunk {
        if (it.bytes.len == 0) return null;
        if (it.bytes.len < 4) return error.InvalidPacket;
        const len = std.mem.readInt(u16, it.bytes[2..4], .big);
        if (len < 4 or len > it.bytes.len) return error.InvalidPacket;
        const chunk: Chunk = .{ .type = @fromBackingInt(@intCast(it.bytes[0])), .flags = it.bytes[1], .value = it.bytes[4..len] };
        it.bytes = it.bytes[@min(std.mem.alignForward(usize, len, 4), it.bytes.len)..];
        return chunk;
    }
};

pub const ParameterIterator = struct {
    bytes: []const u8,

    pub fn next(it: *ParameterIterator) ParseError!?struct { Parameter, []const u8 } {
        if (it.bytes.len == 0) return null;
        if (it.bytes.len < 4) return error.InvalidPacket;
        const len = std.mem.readInt(u16, it.bytes[2..4], .big);
        if (len < 4 or len > it.bytes.len) return error.InvalidPacket;
        const kind: Parameter = @fromBackingInt(@intCast(std.mem.readInt(u16, it.bytes[0..2], .big)));
        const value = it.bytes[4..len];
        it.bytes = it.bytes[@min(std.mem.alignForward(usize, len, 4), it.bytes.len)..];
        return .{ kind, value };
    }
};

/// A DATA or I-DATA chunk. `mid` holds the SSN of a DATA chunk; `fsn` is
/// only meaningful for I-DATA, where the first fragment carries the PPID instead.
pub const Data = struct {
    flags: DataFlags,
    tsn: u32,
    stream: u16,
    mid: u32,
    fsn: u32 = 0,
    ppid: u32,
    payload: []const u8,

    pub fn parse(chunk: Chunk) ParseError!Data {
        // Empty DATA chunks are a protocol violation (RFC 9260 section 6.2).
        if (chunk.value.len <= 12) return error.InvalidPacket;
        const v = chunk.value;
        return .{
            .flags = @bitCast(chunk.flags),
            .tsn = std.mem.readInt(u32, v[0..4], .big),
            .stream = std.mem.readInt(u16, v[4..6], .big),
            .mid = std.mem.readInt(u16, v[6..8], .big),
            .ppid = std.mem.readInt(u32, v[8..12], .big),
            .payload = v[12..],
        };
    }

    pub fn parseInterleaved(chunk: Chunk) ParseError!Data {
        if (chunk.value.len <= 16) return error.InvalidPacket;
        const v = chunk.value;
        const flags: DataFlags = @bitCast(chunk.flags);
        const field = std.mem.readInt(u32, v[12..16], .big);
        // Only the first fragment has FSN 0, and it carries the PPID in its place.
        if (!flags.begin and field == 0) return error.InvalidPacket;
        return .{
            .flags = flags,
            .tsn = std.mem.readInt(u32, v[0..4], .big),
            .stream = std.mem.readInt(u16, v[4..6], .big),
            .mid = std.mem.readInt(u32, v[8..12], .big),
            .fsn = if (flags.begin) 0 else field,
            .ppid = if (flags.begin) field else 0,
            .payload = v[16..],
        };
    }
};

pub const Init = struct {
    initiate_tag: u32,
    a_rwnd: u32,
    outbound_streams: u16,
    inbound_streams: u16,
    initial_tsn: u32,
    forward_tsn: bool = false,
    reconfig: bool = false,
    interleaving: bool = false,
    iforward_tsn: bool = false,
    zero_checksum: bool = false,
    cookie: ?[]const u8 = null,

    pub fn parse(chunk: Chunk) ParseError!Init {
        const v = chunk.value;
        if (v.len < 16) return error.InvalidPacket;
        var init: Init = .{
            .initiate_tag = std.mem.readInt(u32, v[0..4], .big),
            .a_rwnd = std.mem.readInt(u32, v[4..8], .big),
            .outbound_streams = std.mem.readInt(u16, v[8..10], .big),
            .inbound_streams = std.mem.readInt(u16, v[10..12], .big),
            .initial_tsn = std.mem.readInt(u32, v[12..16], .big),
        };
        if (init.initiate_tag == 0 or init.outbound_streams == 0 or init.inbound_streams == 0) return error.InvalidPacket;

        var params: ParameterIterator = .{ .bytes = v[16..] };
        while (try params.next()) |param| {
            const kind, const value = param;
            switch (kind) {
                .state_cookie => init.cookie = value,
                .forward_tsn_supported => init.forward_tsn = true,
                .zero_checksum_acceptable => init.zero_checksum = value.len == 4 and
                    std.mem.readInt(u32, value[0..4], .big) == dtls_error_detection,
                .supported_extensions => for (value) |t| switch (@as(Type, @fromBackingInt(@intCast(t)))) {
                    .forward_tsn => init.forward_tsn = true,
                    .reconfig => init.reconfig = true,
                    .idata => init.interleaving = true,
                    .iforward_tsn => init.iforward_tsn = true,
                    else => {},
                },
                else => {
                    // The top bit says whether an unknown parameter may be skipped.
                    if (@backingInt(kind) & 0x8000 == 0) break;
                },
            }
        }
        return init;
    }
};

pub const GapBlock = struct { start: u16, end: u16 };

pub const Sack = struct {
    cumulative_tsn: u32,
    a_rwnd: u32,
    gaps: []const u8,
    duplicates: u16,
    /// False for the cumulative TSN a SHUTDOWN carries, which says nothing
    /// about gaps (RFC 9260 section 9.2).
    reports_gaps: bool = true,

    pub fn parse(chunk: Chunk) ParseError!Sack {
        const v = chunk.value;
        if (v.len < 12) return error.InvalidPacket;
        const gap_count = std.mem.readInt(u16, v[8..10], .big);
        const dup_count = std.mem.readInt(u16, v[10..12], .big);
        if (v.len < 12 + @as(usize, gap_count) * 4 + @as(usize, dup_count) * 4) return error.InvalidPacket;
        return .{
            .cumulative_tsn = std.mem.readInt(u32, v[0..4], .big),
            .a_rwnd = std.mem.readInt(u32, v[4..8], .big),
            .gaps = v[12..][0 .. @as(usize, gap_count) * 4],
            .duplicates = dup_count,
        };
    }

    pub fn gap(s: *const Sack, index: usize) GapBlock {
        const b = s.gaps[index * 4 ..][0..4];
        return .{ .start = std.mem.readInt(u16, b[0..2], .big), .end = std.mem.readInt(u16, b[2..4], .big) };
    }

    pub fn gapCount(s: *const Sack) usize {
        return s.gaps.len / 4;
    }
};

/// A FORWARD-TSN or I-FORWARD-TSN chunk. FORWARD-TSN entries only name
/// ordered messages, by SSN.
pub const ForwardTsn = struct {
    new_cumulative_tsn: u32,
    streams: []const u8,
    interleaved: bool = false,

    pub const Entry = struct { stream: u16, unordered: bool, mid: u32 };

    pub fn parse(chunk: Chunk) ParseError!ForwardTsn {
        const interleaved = chunk.type == .iforward_tsn;
        const size: usize = if (interleaved) 8 else 4;
        const v = chunk.value;
        if (v.len < 4 or (v.len - 4) % size != 0) return error.InvalidPacket;
        return .{ .new_cumulative_tsn = std.mem.readInt(u32, v[0..4], .big), .streams = v[4..], .interleaved = interleaved };
    }

    pub fn count(f: *const ForwardTsn) usize {
        return f.streams.len / @as(usize, if (f.interleaved) 8 else 4);
    }

    pub fn entry(f: *const ForwardTsn, index: usize) Entry {
        if (f.interleaved) {
            const b = f.streams[index * 8 ..][0..8];
            return .{
                .stream = std.mem.readInt(u16, b[0..2], .big),
                .unordered = b[3] & 1 != 0,
                .mid = std.mem.readInt(u32, b[4..8], .big),
            };
        }
        const b = f.streams[index * 4 ..][0..4];
        return .{ .stream = std.mem.readInt(u16, b[0..2], .big), .unordered = false, .mid = std.mem.readInt(u16, b[2..4], .big) };
    }
};

/// Builds one packet in a caller buffer. Chunks are only added when they fit.
pub const Writer = struct {
    buffer: []u8,
    len: usize = common_header_len,

    pub fn init(buffer: []u8, header: Header) Writer {
        std.debug.assert(buffer.len >= common_header_len);
        std.mem.writeInt(u16, buffer[0..2], header.source_port, .big);
        std.mem.writeInt(u16, buffer[2..4], header.destination_port, .big);
        std.mem.writeInt(u32, buffer[4..8], header.verification_tag, .big);
        return .{ .buffer = buffer };
    }

    pub fn remaining(w: *const Writer) usize {
        return w.buffer.len - w.len;
    }

    pub fn isEmpty(w: *const Writer) bool {
        return w.len == common_header_len;
    }

    /// Space for a chunk with a `value_len`-byte value, or null if it does not fit.
    pub fn chunk(w: *Writer, kind: Type, flags: u8, value_len: usize) ?[]u8 {
        const total = 4 + value_len;
        const padded = std.mem.alignForward(usize, total, 4);
        if (padded > w.remaining() or total > std.math.maxInt(u16)) return null;
        const at = w.buffer[w.len..];
        at[0] = @backingInt(kind);
        at[1] = flags;
        std.mem.writeInt(u16, at[2..4], @intCast(total), .big);
        @memset(at[total..padded], 0);
        w.len += padded;
        return at[4..total];
    }

    pub fn finish(w: *Writer) []u8 {
        const packet = w.buffer[0..w.len];
        std.mem.writeInt(u32, packet[8..12], checksum(packet), .little);
        return packet;
    }

    /// Finishes with a zero checksum, for a peer that accepts one (RFC 9653).
    pub fn finishUnchecked(w: *Writer) []u8 {
        const packet = w.buffer[0..w.len];
        @memset(packet[8..12], 0);
        return packet;
    }
};

pub fn writeParameter(out: []u8, kind: Parameter, value: []const u8) usize {
    std.mem.writeInt(u16, out[0..2], @backingInt(kind), .big);
    std.mem.writeInt(u16, out[2..4], @intCast(4 + value.len), .big);
    @memcpy(out[4..][0..value.len], value);
    const padded = std.mem.alignForward(usize, 4 + value.len, 4);
    @memset(out[4 + value.len .. padded], 0);
    return padded;
}

pub fn parameterLength(value_len: usize) usize {
    return std.mem.alignForward(usize, 4 + value_len, 4);
}

test "serial arithmetic wraps" {
    try std.testing.expect(before(@as(u32, 0xFFFF_FFF0), 5));
    try std.testing.expect(!before(@as(u32, 5), 0xFFFF_FFF0));
    try std.testing.expect(atOrBefore(@as(u16, 7), 7));
    try std.testing.expect(before(@as(u16, 65535), 0));
}

test "packet round trip with checksum" {
    var buffer: [64]u8 = undefined;
    var w: Writer = .init(&buffer, .{ .source_port = 5000, .destination_port = 5000, .verification_tag = 0x01020304 });
    const value = w.chunk(.cookie_echo, 0, 5).?;
    @memcpy(value, "hello");
    const packet = w.finish();

    const header, const chunks = try parsePacket(packet, false);
    try std.testing.expectEqual(@as(u32, 0x01020304), header.verification_tag);
    var it: Iterator = .{ .bytes = chunks };
    const c = (try it.next()).?;
    try std.testing.expectEqual(Type.cookie_echo, c.type);
    try std.testing.expectEqualStrings("hello", c.value);
    try std.testing.expect((try it.next()) == null);

    var corrupt = buffer;
    corrupt[14] ^= 0x40;
    try std.testing.expectError(error.InvalidPacket, parsePacket(corrupt[0..packet.len], false));
}

test "known CRC32C value" {
    var crc = Crc32c.init();
    crc.update("123456789");
    try std.testing.expectEqual(@as(u32, 0xE3069283), crc.final());
}

test "a zero checksum passes only where it was announced" {
    var buffer: [64]u8 = undefined;
    var w: Writer = .init(&buffer, .{ .source_port = 5000, .destination_port = 5000, .verification_tag = 7 });
    @memcpy(w.chunk(.cookie_ack, 0, 0).?, "");
    const packet = w.finishUnchecked();
    try std.testing.expectError(error.InvalidPacket, parsePacket(packet, false));
    _ = try parsePacket(packet, true);
}
