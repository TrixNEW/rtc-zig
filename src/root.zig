const std = @import("std");
const mbedtls = @import("mbedtls");

test "mbedtls links" {
    var ssl: mbedtls.mbedtls_ssl_context = undefined;
    mbedtls.mbedtls_ssl_init(&ssl);
    mbedtls.mbedtls_ssl_free(&ssl);
}
