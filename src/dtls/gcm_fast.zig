//! gcm.zig built for AES-NI, PCLMULQDQ and AVX, which gcm_dispatch.zig only
//! calls once the CPU is known to have them.

comptime {
    @import("gcm_api.zig").exportAll(@import("gcm.zig").api, "rtc_gcm_fast_");
}
