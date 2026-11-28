#!/usr/bin/env bash
# Builds the libdatachannel baseline for benchmarks and interop: unpatched
# v0.24.5 on Mbed TLS 3.6.7, plus Zig 0.17.0, under $DEPS (default
# ~/rtc-bench-deps). Linux x86_64 only. Safe to re-run.
set -euo pipefail

D="${DEPS:-$HOME/rtc-bench-deps}"
P=$D/native
mkdir -p "$D/src"
cd "$D"

if [ ! -x zig/zig ]; then
    curl -fL -o zig.tar.xz https://ziglang.org/download/0.17.0/zig-x86_64-linux-0.17.0.tar.xz
    echo "1cbe9df9f27e6b78d14ccbca43b6703a404ef79ef1c463de901d7f088d4e2026  zig.tar.xz" | sha256sum -c
    mkdir -p zig && tar -xJf zig.tar.xz -C zig --strip-components=1 && rm zig.tar.xz
fi
test "$(zig/zig version)" = 0.17.0

[ -d src/mbedtls/.git ] || git clone --branch mbedtls-3.6.7 --depth 1 --recurse-submodules --shallow-submodules \
    https://github.com/Mbed-TLS/mbedtls.git src/mbedtls
[ -d src/libdatachannel/.git ] || git clone --branch v0.24.5 --depth 1 --recurse-submodules --shallow-submodules \
    https://github.com/paullouisageneau/libdatachannel.git src/libdatachannel
test "$(git -C src/mbedtls rev-parse HEAD)" = 068ff080b369adfac81509f9b57b2afabaf82dc5
test "$(git -C src/libdatachannel rev-parse HEAD)" = 443f6934d9007eb7076ab7825ba330f355fcbead

# libdatachannel requires the use_srtp extension even without media.
(cd src/mbedtls && python3 scripts/config.py set MBEDTLS_SSL_DTLS_SRTP)
cmake -S src/mbedtls -B build/mbedtls -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$P" \
    -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON
cmake --build build/mbedtls -j"$(nproc)" --target install

# Upstream FindMbedTLS links the static crypto archive before x509; listing it
# again at the end resolves x509's references. No source changes.
cmake -S src/libdatachannel -B build/libdatachannel -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$P" \
    -DCMAKE_PREFIX_PATH="$P" -DUSE_MBEDTLS=ON -DNO_MEDIA=ON -DNO_WEBSOCKET=ON -DNO_TESTS=ON \
    -DNO_EXAMPLES=ON -DBUILD_SHARED_LIBS=ON -DCMAKE_CXX_STANDARD_LIBRARIES="$P/lib/libmbedcrypto.a"
cmake --build build/libdatachannel -j"$(nproc)" --target install
! nm -D --undefined-only "$P/lib/libdatachannel.so" | grep mbedtls_

echo "NATIVE=$P ZIG=$D/zig/zig"
