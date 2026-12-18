//! The subset of SDP (RFC 8866) and JSEP (RFC 9429) that a data-channel-only
//! peer needs: one `m=application` section carrying ICE, DTLS, and SCTP
//! parameters. Other media sections in a remote offer are recorded so the
//! answer can reject them in place.

const std = @import("std");
const net = @import("net.zig");
const ice = @import("ice.zig");
const IpAddress = net.IpAddress;
const Writer = std.Io.Writer;

pub const max_candidates = 32;
pub const max_rejected = 8;
pub const max_size = 64 * 1024;
/// RFC 8841 section 6.1: the limit a peer has when it advertises none.
pub const default_max_message_size = 65536;

pub const Error = error{InvalidSdp};

pub const Setup = enum {
    actpass,
    active,
    passive,

    fn parse(text: []const u8) ?Setup {
        return std.meta.stringToEnum(Setup, text);
    }
};

pub const Fingerprint = struct {
    algorithm: Algorithm,
    len: u8,
    /// Bytes past `len` are zero, so whole arrays compare correctly.
    digest: [64]u8,

    pub const Algorithm = enum {
        @"sha-1",
        @"sha-224",
        @"sha-256",
        @"sha-384",
        @"sha-512",

        pub fn digestLength(a: Algorithm) u8 {
            return switch (a) {
                .@"sha-1" => 20,
                .@"sha-224" => 28,
                .@"sha-256" => 32,
                .@"sha-384" => 48,
                .@"sha-512" => 64,
            };
        }
    };

    pub fn bytes(f: *const Fingerprint) []const u8 {
        return f.digest[0..f.len];
    }

    pub fn of(algorithm: Algorithm, der: []const u8) Fingerprint {
        var f: Fingerprint = .{ .algorithm = algorithm, .len = algorithm.digestLength(), .digest = @splat(0) };
        const h = std.crypto.hash;
        switch (algorithm) {
            .@"sha-1" => h.Sha1.hash(der, f.digest[0..20], .{}),
            .@"sha-224" => h.sha2.Sha224.hash(der, f.digest[0..28], .{}),
            .@"sha-256" => h.sha2.Sha256.hash(der, f.digest[0..32], .{}),
            .@"sha-384" => h.sha2.Sha384.hash(der, f.digest[0..48], .{}),
            .@"sha-512" => h.sha2.Sha512.hash(der, f.digest[0..64], .{}),
        }
        return f;
    }

    pub fn eql(a: *const Fingerprint, b: *const Fingerprint) bool {
        return a.algorithm == b.algorithm and std.mem.eql(u8, a.bytes(), b.bytes());
    }

    fn parse(text: []const u8) ?Fingerprint {
        const space = std.mem.indexOfScalar(u8, text, ' ') orelse return null;
        var lower: [8]u8 = undefined;
        if (space > lower.len) return null;
        const name = std.ascii.lowerString(&lower, text[0..space]);
        const algorithm = std.meta.stringToEnum(Algorithm, name) orelse return null;

        var f: Fingerprint = .{ .algorithm = algorithm, .len = algorithm.digestLength(), .digest = @splat(0) };
        const hex = std.mem.trim(u8, text[space + 1 ..], " ");
        if (hex.len != @as(usize, f.len) * 3 - 1) return null;
        for (f.digest[0..f.len], 0..) |*byte, i| {
            if (i > 0 and hex[i * 3 - 1] != ':') return null;
            byte.* = std.fmt.parseInt(u8, hex[i * 3 ..][0..2], 16) catch return null;
        }
        return f;
    }

    pub fn format(f: *const Fingerprint, w: *Writer) Writer.Error!void {
        try w.print("{t} ", .{f.algorithm});
        for (f.bytes(), 0..) |byte, i| {
            if (i > 0) try w.writeByte(':');
            try w.print("{X:0>2}", .{byte});
        }
    }
};

/// A media section of a remote offer that this stack does not handle.
pub const Rejected = struct {
    kind: []const u8,
    proto: []const u8,
    format: []const u8,
    mid: ?[]const u8 = null,
};

/// Remote description. Slices borrow the parsed text.
pub const Remote = struct {
    ice_ufrag: []const u8,
    ice_pwd: []const u8,
    ice_lite: bool = false,
    fingerprints: [4]Fingerprint = undefined,
    fingerprint_count: u8 = 0,
    setup: Setup = .actpass,
    mid: []const u8 = "0",
    sctp_port: u16,
    max_message_size: u64 = default_max_message_size,
    candidates: [max_candidates]ice.Candidate = undefined,
    candidate_count: u8 = 0,
    end_of_candidates: bool = false,
    rejected: [max_rejected]Rejected = undefined,
    rejected_count: u8 = 0,
    /// Index of the data channel section among all media sections.
    section_index: u8 = 0,

    pub fn remoteCandidates(r: *const Remote) []const ice.Candidate {
        return r.candidates[0..r.candidate_count];
    }

    pub fn remoteFingerprints(r: *const Remote) []const Fingerprint {
        return r.fingerprints[0..r.fingerprint_count];
    }
};

pub fn parse(text: []const u8) Error!Remote {
    if (text.len > max_size) return error.InvalidSdp;

    var session: struct {
        ufrag: ?[]const u8 = null,
        pwd: ?[]const u8 = null,
        setup: ?Setup = null,
        fingerprints: [4]Fingerprint = undefined,
        fingerprint_count: u8 = 0,
    } = .{};
    var r: Remote = .{ .ice_ufrag = "", .ice_pwd = "", .sctp_port = 0 };
    var ufrag: ?[]const u8 = null;
    var pwd: ?[]const u8 = null;
    var setup: ?Setup = null;
    var sctp_port: ?u16 = null;

    const Section = enum { session, data, other };
    var section: Section = .session;
    var found = false;
    var media_count: u8 = 0;

    var lines = std.mem.splitScalar(u8, text, '\n');
    var data_lines: @TypeOf(lines) = undefined;
    while (lines.next()) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (line.len == 0) continue;
        if (line.len < 2 or line[1] != '=') return error.InvalidSdp;
        const value = line[2..];

        if (line[0] == 'm') {
            var fields = std.mem.tokenizeScalar(u8, value, ' ');
            const kind = fields.next() orelse return error.InvalidSdp;
            _ = fields.next() orelse return error.InvalidSdp;
            const proto = fields.next() orelse return error.InvalidSdp;
            const format = fields.rest();
            const is_data = std.mem.eql(u8, kind, "application") and
                (std.mem.eql(u8, proto, "UDP/DTLS/SCTP") or std.mem.eql(u8, proto, "DTLS/SCTP"));

            if (is_data and !found) {
                found = true;
                section = .data;
                data_lines = lines;
                r.section_index = media_count;
                // Pre-RFC 8841 peers put the SCTP port in the format field.
                if (std.mem.eql(u8, proto, "DTLS/SCTP")) sctp_port = std.fmt.parseInt(u16, format, 10) catch null;
            } else {
                section = .other;
                if (r.rejected_count == max_rejected) return error.InvalidSdp;
                r.rejected[r.rejected_count] = .{ .kind = kind, .proto = proto, .format = format };
                r.rejected_count += 1;
            }
            media_count +|= 1;
            continue;
        }
        if (line[0] != 'a') continue;

        const colon = std.mem.indexOfScalar(u8, value, ':');
        const name = value[0 .. colon orelse value.len];
        const arg = if (colon) |c| value[c + 1 ..] else "";

        if (std.mem.eql(u8, name, "mid")) switch (section) {
            .data => r.mid = arg,
            .other => r.rejected[r.rejected_count - 1].mid = arg,
            .session => {},
        };
        if (section == .other) continue;

        if (std.mem.eql(u8, name, "ice-ufrag")) {
            if (section == .data) ufrag = arg else session.ufrag = arg;
        } else if (std.mem.eql(u8, name, "ice-pwd")) {
            if (section == .data) pwd = arg else session.pwd = arg;
        } else if (std.mem.eql(u8, name, "ice-lite")) {
            r.ice_lite = true;
        } else if (std.mem.eql(u8, name, "setup")) {
            const parsed = Setup.parse(arg) orelse return error.InvalidSdp;
            if (section == .data) setup = parsed else session.setup = parsed;
        } else if (std.mem.eql(u8, name, "fingerprint")) {
            const f = Fingerprint.parse(arg) orelse return error.InvalidSdp;
            if (section == .data) {
                if (r.fingerprint_count < r.fingerprints.len) {
                    r.fingerprints[r.fingerprint_count] = f;
                    r.fingerprint_count += 1;
                }
            } else if (session.fingerprint_count < session.fingerprints.len) {
                session.fingerprints[session.fingerprint_count] = f;
                session.fingerprint_count += 1;
            }
        } else if (section != .data) {
            continue;
        } else if (std.mem.eql(u8, name, "sctp-port")) {
            sctp_port = std.fmt.parseInt(u16, arg, 10) catch return error.InvalidSdp;
        } else if (std.mem.eql(u8, name, "sctpmap")) {
            const space = std.mem.indexOfScalar(u8, arg, ' ') orelse return error.InvalidSdp;
            sctp_port = std.fmt.parseInt(u16, arg[0..space], 10) catch return error.InvalidSdp;
        } else if (std.mem.eql(u8, name, "max-message-size")) {
            r.max_message_size = std.fmt.parseInt(u64, arg, 10) catch return error.InvalidSdp;
        } else if (std.mem.eql(u8, name, "end-of-candidates")) {
            r.end_of_candidates = true;
        }
    }

    if (!found) return error.InvalidSdp;
    r.ice_ufrag = ufrag orelse session.ufrag orelse return error.InvalidSdp;
    r.ice_pwd = pwd orelse session.pwd orelse return error.InvalidSdp;
    r.setup = setup orelse session.setup orelse .actpass;
    r.sctp_port = sctp_port orelse return error.InvalidSdp;
    if (r.fingerprint_count == 0) {
        r.fingerprints = session.fingerprints;
        r.fingerprint_count = session.fingerprint_count;
    }
    if (r.fingerprint_count == 0) return error.InvalidSdp;
    if (!validIceString(r.ice_ufrag, 4) or !validIceString(r.ice_pwd, 22)) return error.InvalidSdp;
    // Media credentials can follow the candidates and override the session.
    while (data_lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "m=")) break;
        if (!std.mem.startsWith(u8, line, "a=candidate:")) continue;
        const parsed = parseTrickle(line) catch continue;
        if (parsed.ufrag) |tag| if (!std.mem.eql(u8, tag, r.ice_ufrag)) continue;
        r.candidates[r.candidate_count] = parsed.candidate;
        r.candidate_count += 1;
        if (r.candidate_count == max_candidates) break;
    }
    return r;
}

/// ICE credentials are ice-chars (RFC 8839 section 5.4), with a minimum length.
fn validIceString(text: []const u8, min: usize) bool {
    if (text.len < min or text.len > 256) return false;
    for (text) |c| {
        if (!std.ascii.isAlphanumeric(c) and c != '+' and c != '/') return false;
    }
    return true;
}

/// Parses `candidate:...` with or without the `a=` prefix (RFC 8839 section 5.1).
pub fn parseCandidate(text: []const u8) Error!ice.Candidate {
    return (try parseTrickle(text)).candidate;
}

/// The optional ICE generation tag borrows the candidate line.
pub fn parseTrickle(text: []const u8) Error!struct { candidate: ice.Candidate, ufrag: ?[]const u8 } {
    var line = std.mem.trim(u8, text, " \r\n");
    if (std.mem.startsWith(u8, line, "a=")) line = line[2..];
    if (!std.mem.startsWith(u8, line, "candidate:")) return error.InvalidSdp;

    var fields = std.mem.tokenizeScalar(u8, line["candidate:".len..], ' ');
    const foundation = fields.next() orelse return error.InvalidSdp;
    const component = std.fmt.parseInt(u8, fields.next() orelse return error.InvalidSdp, 10) catch return error.InvalidSdp;
    const transport = fields.next() orelse return error.InvalidSdp;
    const priority = std.fmt.parseInt(u32, fields.next() orelse return error.InvalidSdp, 10) catch return error.InvalidSdp;
    const host = fields.next() orelse return error.InvalidSdp;
    const port = std.fmt.parseInt(u16, fields.next() orelse return error.InvalidSdp, 10) catch return error.InvalidSdp;
    if (!std.mem.eql(u8, fields.next() orelse "", "typ")) return error.InvalidSdp;
    const kind = std.meta.stringToEnum(ice.Candidate.Kind, fields.next() orelse "") orelse return error.InvalidSdp;

    if (component != 1 or !std.ascii.eqlIgnoreCase(transport, "udp")) return error.InvalidSdp;
    if (foundation.len == 0 or foundation.len > ice.Foundation.capacity) return error.InvalidSdp;

    var candidate: ice.Candidate = .{
        .kind = kind,
        .address = IpAddress.parse(host, port) catch return error.InvalidSdp,
        .priority = priority,
        .foundation = .init(foundation),
    };

    var related_host: ?[]const u8 = null;
    var related_port: ?u16 = null;
    var ufrag: ?[]const u8 = null;
    while (fields.next()) |key| {
        if (std.ascii.eqlIgnoreCase(key, "ufrag")) {
            if (ufrag != null) return error.InvalidSdp;
            ufrag = fields.next() orelse return error.InvalidSdp;
            if (!validIceString(ufrag.?, 4)) return error.InvalidSdp;
            continue;
        }
        const arg = fields.next() orelse break;
        if (std.mem.eql(u8, key, "raddr")) related_host = arg;
        if (std.mem.eql(u8, key, "rport")) related_port = std.fmt.parseInt(u16, arg, 10) catch null;
    }
    if (related_host != null and related_port != null) {
        candidate.related = IpAddress.parse(related_host.?, related_port.?) catch null;
    }
    return .{ .candidate = candidate, .ufrag = ufrag };
}

/// Writes the attribute value, without the `a=` prefix.
pub fn formatCandidate(c: *const ice.Candidate, w: *Writer) Writer.Error!void {
    try w.print("candidate:{s} 1 udp {d} ", .{ c.foundation.slice(), c.priority });
    try net.formatHost(c.address, w);
    try w.print(" {d} typ {t}", .{ c.address.getPort(), c.kind });
    if (c.related) |related| {
        try w.writeAll(" raddr ");
        try net.formatHost(related, w);
        try w.print(" rport {d}", .{related.getPort()});
    }
}

pub const CandidatePolicy = enum {
    /// Serialize all candidates gathered so far and advertise trickle support.
    gathered,
    /// Deliver all candidates separately through events.
    trickle,
    /// Signal a single description with a default candidate and no trickle.
    complete,
};

pub const Local = struct {
    candidate_policy: CandidatePolicy = .gathered,
    session_id: u64,
    session_version: u64,
    ice_ufrag: []const u8,
    ice_pwd: []const u8,
    ice_lite: bool,
    fingerprint: Fingerprint,
    setup: Setup,
    mid: []const u8,
    sctp_port: u16,
    max_message_size: u64,
    candidates: []const ice.Candidate,
    end_of_candidates: bool,
    /// Sections of the remote offer to reject, in order, around the data section.
    rejected: []const Rejected = &.{},
    section_index: u8 = 0,
};

pub fn write(local: *const Local, w: *Writer) Writer.Error!void {
    try w.print("v=0\r\no=- {d} {d} IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n", .{ local.session_id, local.session_version });
    if (local.ice_lite) try w.writeAll("a=ice-lite\r\n");
    try w.print("a=group:BUNDLE {s}\r\na=msid-semantic: WMS\r\n", .{local.mid});

    var rejected = local.rejected;
    while (rejected.len > 0 and local.section_index > local.rejected.len - rejected.len) {
        try writeRejected(&rejected[0], w);
        rejected = rejected[1..];
    }

    if (local.candidate_policy == .complete and local.candidates.len > 0) {
        const host = local.candidates[0].address;
        try w.print("m=application {d} UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN {s} ", .{ host.getPort(), if (host == .ip4) "IP4" else "IP6" });
        try net.formatHost(host, w);
        try w.writeAll("\r\n");
    } else try w.writeAll("m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n");
    try w.print("a=mid:{s}\r\na=ice-ufrag:{s}\r\na=ice-pwd:{s}\r\n", .{ local.mid, local.ice_ufrag, local.ice_pwd });
    if (!local.ice_lite and local.candidate_policy != .complete) try w.writeAll("a=ice-options:trickle\r\n");
    try w.print("a=fingerprint:{f}\r\na=setup:{t}\r\n", .{ &local.fingerprint, local.setup });
    try w.print("a=sctp-port:{d}\r\na=max-message-size:{d}\r\n", .{ local.sctp_port, local.max_message_size });
    if (local.candidate_policy != .trickle) for (local.candidates) |*c| {
        try w.writeAll("a=");
        try formatCandidate(c, w);
        try w.writeAll("\r\n");
    };
    if (local.candidate_policy == .complete or (local.candidate_policy == .gathered and local.end_of_candidates)) try w.writeAll("a=end-of-candidates\r\n");

    for (rejected) |*section| try writeRejected(section, w);
}

fn writeRejected(section: *const Rejected, w: *Writer) Writer.Error!void {
    try w.print("m={s} 0 {s} {s}\r\nc=IN IP4 0.0.0.0\r\n", .{ section.kind, section.proto, section.format });
    if (section.mid) |mid| try w.print("a=mid:{s}\r\n", .{mid});
}

const testing = std.testing;

// Offer produced by libwebrtc for a data-channel-only connection.
const chrome_offer =
    "v=0\r\n" ++
    "o=- 4215775240449105457 2 IN IP4 127.0.0.1\r\n" ++
    "s=-\r\n" ++
    "t=0 0\r\n" ++
    "a=group:BUNDLE 0\r\n" ++
    "a=extmap-allow-mixed\r\n" ++
    "a=msid-semantic: WMS\r\n" ++
    "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
    "c=IN IP4 0.0.0.0\r\n" ++
    "a=candidate:1467250027 1 udp 2122260223 192.168.0.196 46243 typ host generation 0 network-id 1\r\n" ++
    "a=candidate:1467250027 1 tcp 1518280447 192.168.0.196 9 typ host tcptype active generation 0\r\n" ++
    "a=candidate:2988233396 1 udp 2122194687 3f6b2a2c-1d7e-4f54-a1b7-2b9e0c5d1f3e.local 50172 typ host\r\n" ++
    "a=candidate:842163049 1 udp 1686052607 203.0.113.9 46243 typ srflx raddr 192.168.0.196 rport 46243 generation 0\r\n" ++
    "a=ice-ufrag:9Kc+\r\n" ++
    "a=ice-pwd:mQ0pJRl0bEJkW87fdZ0t8eE6\r\n" ++
    "a=ice-options:trickle\r\n" ++
    "a=fingerprint:sha-256 6B:8B:5D:EA:59:04:20:23:29:C8:87:1C:CD:87:32:BE:DD:8C:66:A5:8E:50:55:EA:8C:D3:B6:5C:09:5E:D6:BC\r\n" ++
    "a=setup:actpass\r\n" ++
    "a=mid:0\r\n" ++
    "a=sctp-port:5000\r\n" ++
    "a=max-message-size:262144\r\n";

test "parses a browser offer" {
    const r = try parse(chrome_offer);
    try testing.expectEqualStrings("9Kc+", r.ice_ufrag);
    try testing.expectEqualStrings("mQ0pJRl0bEJkW87fdZ0t8eE6", r.ice_pwd);
    try testing.expectEqual(Setup.actpass, r.setup);
    try testing.expectEqual(@as(u16, 5000), r.sctp_port);
    try testing.expectEqual(@as(u64, 262144), r.max_message_size);
    try testing.expectEqual(Fingerprint.Algorithm.@"sha-256", r.fingerprints[0].algorithm);
    try testing.expectEqual(@as(u8, 0x6B), r.fingerprints[0].digest[0]);

    const candidates = r.remoteCandidates();
    try testing.expectEqual(@as(usize, 2), candidates.len);
    try testing.expectEqual(ice.Candidate.Kind.host, candidates[0].kind);
    try testing.expectEqual(@as(u16, 46243), candidates[0].address.getPort());
    try testing.expectEqual(ice.Candidate.Kind.srflx, candidates[1].kind);
    try testing.expect(candidates[1].related != null);
}

test "inline candidates use the final media ICE generation" {
    const r = try parse("a=ice-ufrag:old1\r\n" ++ chrome_offer ++
        "a=candidate:1 1 udp 1 192.0.2.1 1234 typ host ufrag old1\r\n" ++
        "a=candidate:2 1 udp 1 192.0.2.2 2345 typ host ufrag new1\r\n" ++
        "a=ice-ufrag:new1\r\n");
    try testing.expectEqual(3, r.candidate_count);
    try testing.expectEqual(2345, r.candidates[2].address.getPort());
}

test "round trips a local description" {
    const fingerprint = Fingerprint.of(.@"sha-256", "certificate");
    const candidate: ice.Candidate = .{
        .kind = .host,
        .address = try IpAddress.parse("2001:db8::5", 4000),
        .priority = 2130706431,
        .foundation = .init("abc"),
    };
    const local: Local = .{
        .session_id = 1,
        .session_version = 2,
        .ice_ufrag = "abcd",
        .ice_pwd = "0123456789abcdef012345",
        .ice_lite = false,
        .fingerprint = fingerprint,
        .setup = .active,
        .mid = "data",
        .sctp_port = 5000,
        .max_message_size = 0,
        .candidates = &.{candidate},
        .end_of_candidates = true,
    };

    var buffer: [2048]u8 = undefined;
    var w: Writer = .fixed(&buffer);
    try write(&local, &w);

    const r = try parse(w.buffered());
    try testing.expectEqualStrings("abcd", r.ice_ufrag);
    try testing.expectEqualStrings("data", r.mid);
    try testing.expectEqual(Setup.active, r.setup);
    try testing.expectEqual(@as(u64, 0), r.max_message_size);
    try testing.expect(r.fingerprints[0].eql(&fingerprint));
    try testing.expect(r.end_of_candidates);
    try testing.expect(r.candidates[0].address.eql(&candidate.address));
}

test "answer keeps rejected sections in order" {
    const offer =
        "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\n" ++
        "a=ice-ufrag:abcd\r\na=ice-pwd:0123456789abcdef012345\r\n" ++
        "a=fingerprint:sha-256 6B:8B:5D:EA:59:04:20:23:29:C8:87:1C:CD:87:32:BE:DD:8C:66:A5:8E:50:55:EA:8C:D3:B6:5C:09:5E:D6:BC\r\n" ++
        "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=mid:a\r\n" ++
        "m=application 9 DTLS/SCTP 5000\r\na=mid:d\r\na=sctpmap:5000 webrtc-datachannel 1024\r\n";
    const r = try parse(offer);
    try testing.expectEqual(@as(u8, 1), r.section_index);
    try testing.expectEqual(@as(u16, 5000), r.sctp_port);
    try testing.expectEqual(default_max_message_size, r.max_message_size);
    try testing.expectEqualStrings("a", r.rejected[0].mid.?);

    const local: Local = .{
        .session_id = 1,
        .session_version = 1,
        .ice_ufrag = "wxyz",
        .ice_pwd = "0123456789abcdef012345",
        .ice_lite = false,
        .fingerprint = r.fingerprints[0],
        .setup = .active,
        .mid = r.mid,
        .sctp_port = 5000,
        .max_message_size = 262144,
        .candidates = &.{},
        .end_of_candidates = false,
        .rejected = r.rejected[0..r.rejected_count],
        .section_index = r.section_index,
    };
    var buffer: [2048]u8 = undefined;
    var w: Writer = .fixed(&buffer);
    try write(&local, &w);
    const audio = std.mem.indexOf(u8, w.buffered(), "m=audio 0").?;
    const data = std.mem.indexOf(u8, w.buffered(), "m=application").?;
    try testing.expect(audio < data);
}

test "rejects invalid descriptions" {
    try testing.expectError(error.InvalidSdp, parse("v=0\r\n"));
    try testing.expectError(error.InvalidSdp, parse("garbage"));
    const missing_port = "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
        "a=ice-ufrag:abcd\r\na=ice-pwd:0123456789abcdef012345\r\n" ++
        "a=fingerprint:sha-256 6B:8B:5D:EA:59:04:20:23:29:C8:87:1C:CD:87:32:BE:DD:8C:66:A5:8E:50:55:EA:8C:D3:B6:5C:09:5E:D6:BC\r\n";
    try testing.expectError(error.InvalidSdp, parse(missing_port));
    try testing.expectError(error.InvalidSdp, parseCandidate("candidate:1 1 udp 1 not-an-ip 9 typ host"));
}
