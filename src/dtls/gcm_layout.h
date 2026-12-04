/* Size and alignment of the GCM context Mbed TLS allocates when gcm.zig
 * replaces its GCM; Mbed TLS's own context must fit too (gcm_fallback.c). */

#ifndef RTC_GCM_LAYOUT_H
#define RTC_GCM_LAYOUT_H

#define RTC_GCM_STATE_SIZE 512
#define RTC_GCM_STATE_ALIGN 16

#endif
