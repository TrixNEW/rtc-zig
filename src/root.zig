const std = @import("std");

test {
    _ = @import("stun.zig");
    _ = @import("net.zig");
    _ = @import("sdp.zig");
    _ = @import("ice.zig");
    _ = @import("turn.zig");
    _ = @import("dtls.zig");
    _ = @import("sctp/chunk.zig");
    _ = @import("sctp/inbound.zig");
    _ = @import("sctp/tests.zig");
}
