/* Mbed TLS configuration for DTLS 1.2 in WebRTC data channels.
 *
 * Randomness comes from the caller through mbedtls_ssl_conf_rng, so the
 * entropy and DRBG modules stay out. HelloVerifyRequest cookies are left out
 * because DTLS only runs over a path ICE has already validated, and peers
 * such as libwebrtc never send them either. */

#define MBEDTLS_HAVE_ASM
#define MBEDTLS_DEPRECATED_REMOVED
#define MBEDTLS_PLATFORM_C
/* Counted libc allocations, from memory.zig; Mbed TLS takes no allocator context. */
#define MBEDTLS_PLATFORM_MEMORY
#define MBEDTLS_PLATFORM_CALLOC_MACRO rtc_mbedtls_calloc
#define MBEDTLS_PLATFORM_FREE_MACRO rtc_mbedtls_free
#include <stddef.h>
void *rtc_mbedtls_calloc(size_t count, size_t size);
void rtc_mbedtls_free(void *pointer);

#define MBEDTLS_AES_C
#define MBEDTLS_AESNI_C
#define MBEDTLS_AESCE_C
#define MBEDTLS_GCM_C
/* Set by build.zig on x86_64, and on aarch64 targets with AES, where
 * gcm.zig takes over, directly or through gcm_dispatch.zig. gcm_fallback.c
 * builds Mbed TLS's own GCM for the dispatch. */
#if defined(RTC_FAST_GCM) && !defined(RTC_GCM_FALLBACK)
#define MBEDTLS_GCM_ALT
#endif
#define MBEDTLS_CHACHA20_C
#define MBEDTLS_POLY1305_C
#define MBEDTLS_CHACHAPOLY_C
#define MBEDTLS_CIPHER_C
#define MBEDTLS_MD_C
#define MBEDTLS_SHA224_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_SHA384_C
#define MBEDTLS_SHA512_C
#define MBEDTLS_HMAC_DRBG_C

#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_NIST_OPTIM
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_DP_SECP384R1_ENABLED
#define MBEDTLS_ECP_DP_CURVE25519_ENABLED
#define MBEDTLS_ECDH_C
#define MBEDTLS_ECDSA_C
#define MBEDTLS_ECDSA_DETERMINISTIC
/* Implemented in ecc.zig on Zig's P-256, P-384, and X25519, which are several
 * times faster than the generic bignum code these replace. */
#define MBEDTLS_ECDH_GEN_PUBLIC_ALT
#define MBEDTLS_ECDH_COMPUTE_SHARED_ALT
#define MBEDTLS_ECDSA_SIGN_ALT
#define MBEDTLS_ECDSA_VERIFY_ALT
#define MBEDTLS_RSA_C
#define MBEDTLS_PKCS1_V15
#define MBEDTLS_PKCS1_V21

#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_OID_C
#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
#define MBEDTLS_PK_WRITE_C
#define MBEDTLS_X509_USE_C
#define MBEDTLS_X509_CRT_PARSE_C
#define MBEDTLS_X509_CREATE_C
#define MBEDTLS_X509_CRT_WRITE_C

#define MBEDTLS_SSL_TLS_C
#define MBEDTLS_SSL_CLI_C
#define MBEDTLS_SSL_SRV_C
#define MBEDTLS_SSL_PROTO_TLS1_2
#define MBEDTLS_SSL_PROTO_DTLS
#define MBEDTLS_SSL_DTLS_ANTI_REPLAY
#define MBEDTLS_SSL_DTLS_BADMAC_LIMIT
#define MBEDTLS_SSL_EXTENDED_MASTER_SECRET
#define MBEDTLS_SSL_ALL_ALERT_MESSAGES
/* Only the use_srtp extension (RFC 5764) is negotiated: Pion refuses a
 * handshake without it, even for data channels. No SRTP keys are derived. */
#define MBEDTLS_SSL_DTLS_SRTP
#define MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA_ENABLED
#define MBEDTLS_KEY_EXCHANGE_ECDHE_RSA_ENABLED

/* Records stay under the path MTU, so the default 16 KiB buffers would only
 * cost memory per connection. Handshake messages still fit comfortably. */
#define MBEDTLS_SSL_IN_CONTENT_LEN 4096
#define MBEDTLS_SSL_OUT_CONTENT_LEN 4096
