//! Zig implementations that replace parts of Mbed TLS through its `*_ALT`
//! hooks, built as their own library so they stay optimized in Debug builds.

const options = @import("options");

comptime {
    _ = @import("memory.zig");
    _ = @import("ecc.zig");
    if (options.fast_gcm) _ = @import("gcm.zig");
}

test {
    _ = @import("memory.zig");
    _ = @import("ecc.zig");
    if (options.fast_gcm) _ = @import("gcm.zig");
}
