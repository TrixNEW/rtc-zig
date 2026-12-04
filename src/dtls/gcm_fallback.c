/* Mbed TLS's own AES-GCM under rtc_mbedtls_gcm_* names, for
 * gcm_dispatch.zig to call on CPUs without what gcm.zig needs. It is built
 * without MBEDTLS_GCM_ALT, so its context is Mbed TLS's own, which has to
 * fit in the one the rest of Mbed TLS allocates from gcm_alt.h. */

#define RTC_GCM_FALLBACK
#define mbedtls_gcm_init rtc_mbedtls_gcm_init
#define mbedtls_gcm_free rtc_mbedtls_gcm_free
#define mbedtls_gcm_setkey rtc_mbedtls_gcm_setkey
#define mbedtls_gcm_crypt_and_tag rtc_mbedtls_gcm_crypt_and_tag
#define mbedtls_gcm_auth_decrypt rtc_mbedtls_gcm_auth_decrypt
#define mbedtls_gcm_starts rtc_mbedtls_gcm_starts
#define mbedtls_gcm_update_ad rtc_mbedtls_gcm_update_ad
#define mbedtls_gcm_update rtc_mbedtls_gcm_update
#define mbedtls_gcm_finish rtc_mbedtls_gcm_finish
#define mbedtls_gcm_self_test rtc_mbedtls_gcm_self_test

#include "gcm.c"
#include "gcm_layout.h"

_Static_assert(sizeof(mbedtls_gcm_context) <= RTC_GCM_STATE_SIZE, "Mbed TLS's GCM context outgrew gcm_alt.h");
_Static_assert(_Alignof(mbedtls_gcm_context) <= RTC_GCM_STATE_ALIGN, "Mbed TLS's GCM context is aligned beyond gcm_alt.h");
