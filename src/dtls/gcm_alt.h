/* State of the AES-GCM in gcm.zig, which replaces Mbed TLS's own when the
 * target has AES and carry-less multiply instructions. */

#ifndef RTC_GCM_ALT_H
#define RTC_GCM_ALT_H

typedef struct mbedtls_gcm_context {
    unsigned char state[512] __attribute__((aligned(16)));
} mbedtls_gcm_context;

#endif
