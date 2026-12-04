/* State of the AES-GCM behind MBEDTLS_GCM_ALT: gcm.zig's, or with
 * gcm_dispatch.zig whichever implementation the CPU allows. */

#ifndef RTC_GCM_ALT_H
#define RTC_GCM_ALT_H

#include "gcm_layout.h"

typedef struct mbedtls_gcm_context {
    unsigned char state[RTC_GCM_STATE_SIZE] __attribute__((aligned(RTC_GCM_STATE_ALIGN)));
} mbedtls_gcm_context;

#endif
