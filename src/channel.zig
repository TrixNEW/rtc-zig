//! Data channel definitions and the Data Channel Establishment Protocol
//! (RFC 8832). PPIDs follow RFC 8831 section 8.

const std = @import("std");

pub const ppid = struct {
    pub const dcep: u32 = 50;
    pub const string: u32 = 51;
    pub const binary: u32 = 53;
    pub const string_empty: u32 = 56;
    pub const binary_empty: u32 = 57;
};

pub const max_label = 1024;

/// Reliability and ordering of a channel. Messages may only be dropped when
/// `max_retransmits` or `max_lifetime_ms` is set, and only by that policy.
pub const Options = struct {
    label: []const u8 = "",
    protocol: []const u8 = "",
    ordered: bool = true,
    max_retransmits: ?u16 = null,
    max_lifetime_ms: ?u16 = null,
    /// Out-of-band negotiated stream id: no DCEP handshake, and the remote
    /// must create a channel with the same id.
    id: ?u16 = null,
    priority: u16 = 256,
};

pub const State = enum { connecting, open, closing, closed };

pub const Open = struct {
    ordered: bool,
    max_retransmits: ?u16,
    max_lifetime_ms: ?u16,
    priority: u16,
    label: []const u8,
    protocol: []const u8,
};

const message_open = 0x03;
const message_ack = 0x02;

pub const ack = [_]u8{message_ack};

pub fn isAck(bytes: []const u8) bool {
    return bytes.len == 1 and bytes[0] == message_ack;
}

pub fn encodeOpen(options: *const Options, buffer: []u8) error{NoSpaceLeft}![]u8 {
    const len = 12 + options.label.len + options.protocol.len;
    if (buffer.len < len or options.label.len > max_label or options.protocol.len > max_label) return error.NoSpaceLeft;

    var channel_type: u8 = 0x00;
    var reliability: u32 = 0;
    if (options.max_retransmits) |n| {
        channel_type = 0x01;
        reliability = n;
    } else if (options.max_lifetime_ms) |t| {
        channel_type = 0x02;
        reliability = t;
    }
    if (!options.ordered) channel_type |= 0x80;

    buffer[0] = message_open;
    buffer[1] = channel_type;
    std.mem.writeInt(u16, buffer[2..4], options.priority, .big);
    std.mem.writeInt(u32, buffer[4..8], reliability, .big);
    std.mem.writeInt(u16, buffer[8..10], @intCast(options.label.len), .big);
    std.mem.writeInt(u16, buffer[10..12], @intCast(options.protocol.len), .big);
    @memcpy(buffer[12..][0..options.label.len], options.label);
    @memcpy(buffer[12 + options.label.len ..][0..options.protocol.len], options.protocol);
    return buffer[0..len];
}

pub fn parseOpen(bytes: []const u8) error{InvalidMessage}!Open {
    if (bytes.len < 12 or bytes[0] != message_open) return error.InvalidMessage;
    const label_len = std.mem.readInt(u16, bytes[8..10], .big);
    const protocol_len = std.mem.readInt(u16, bytes[10..12], .big);
    if (label_len > max_label or protocol_len > max_label) return error.InvalidMessage;
    if (bytes.len != 12 + @as(usize, label_len) + protocol_len) return error.InvalidMessage;

    const reliability = std.mem.readInt(u32, bytes[4..8], .big);
    var open: Open = .{
        .ordered = bytes[1] & 0x80 == 0,
        .max_retransmits = null,
        .max_lifetime_ms = null,
        .priority = std.mem.readInt(u16, bytes[2..4], .big),
        .label = bytes[12..][0..label_len],
        .protocol = bytes[12 + label_len ..][0..protocol_len],
    };
    switch (bytes[1] & 0x7f) {
        0x00 => {},
        0x01 => open.max_retransmits = @intCast(@min(reliability, std.math.maxInt(u16))),
        0x02 => open.max_lifetime_ms = @intCast(@min(reliability, std.math.maxInt(u16))),
        else => return error.InvalidMessage,
    }
    return open;
}

test "DCEP open round trip" {
    var buffer: [64]u8 = undefined;
    const options: Options = .{ .label = "UnreliableDataChannel", .ordered = false, .max_retransmits = 0 };
    const encoded = try encodeOpen(&options, &buffer);
    try std.testing.expectEqual(@as(u8, 0x81), encoded[1]);
    const open = try parseOpen(encoded);
    try std.testing.expect(!open.ordered);
    try std.testing.expectEqual(@as(?u16, 0), open.max_retransmits);
    try std.testing.expectEqualStrings("UnreliableDataChannel", open.label);

    try std.testing.expectError(error.InvalidMessage, parseOpen(encoded[0 .. encoded.len - 1]));
    var bad = buffer;
    bad[1] = 0x05;
    try std.testing.expectError(error.InvalidMessage, parseOpen(bad[0..encoded.len]));
}
