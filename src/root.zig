//! WebRTC data channels: ICE, DTLS, SCTP, and DCEP.
//!
//! `Peer` is the Sans-I/O connection; `Runtime` drives many peers over shared
//! UDP sockets for callers that do not bring their own event loop.

pub const Peer = @import("Peer.zig");
pub const Runtime = @import("Runtime.zig");
pub const Connection = @import("Connection.zig");
pub const Certificate = @import("dtls.zig").Certificate;
pub const DtlsRole = @import("dtls.zig").Role;

pub const ChannelOptions = @import("channel.zig").Options;
pub const ChannelState = @import("channel.zig").State;

pub const IceConfig = @import("ice.zig").Config;
pub const IceState = @import("ice.zig").State;
pub const Candidate = @import("ice.zig").Candidate;
pub const TurnServer = @import("turn.zig").Server;
pub const SctpConfig = @import("sctp/Association.zig").Config;

pub const Socket = @import("net.zig").Socket;
pub const Transmit = @import("net.zig").Transmit;
pub const IpAddress = @import("net.zig").IpAddress;
pub const max_datagram = @import("net.zig").max_datagram;
pub const socket_ip4 = @import("net.zig").host_ip4;
pub const socket_ip6 = @import("net.zig").host_ip6;

pub const sdp = @import("sdp.zig");
pub const stun = @import("stun.zig");

/// Protocol layers, for callers composing their own stack.
pub const ice = @import("ice.zig");
pub const dtls = @import("dtls.zig");
pub const SctpAssociation = @import("sctp/Association.zig");

test {
    _ = @import("stun.zig");
    _ = @import("net.zig");
    _ = @import("sdp.zig");
    _ = @import("ice.zig");
    _ = @import("turn.zig");
    _ = @import("dtls.zig");
    _ = @import("channel.zig");
    _ = @import("sctp/chunk.zig");
    _ = @import("sctp/inbound.zig");
    _ = @import("sctp/tests.zig");
    _ = @import("Peer.zig");
    _ = @import("udp.zig");
    _ = @import("Connection.zig");
}
