#!/usr/bin/env sh
# Builds and runs every transport benchmark on Linux and writes JSON lines to
# benchmarks/results/<host>-<date>.jsonl. Summarize with summarize.py.
#
#   NATIVE=<libdatachannel prefix> ZIG=<zig 0.17.0> sh benchmarks/run-linux.sh [trials]
#
# NATIVE must contain include/rtc/rtc.h and lib/libdatachannel.so built from
# unpatched v0.24.5 (benchmarks/setup-baseline.sh). Pion is built with Go.
set -eu

cd "$(dirname "$0")/.."
trials="${1:-3}"
zig="${ZIG:-zig}"
native="${NATIVE:?set NATIVE to the libdatachannel install prefix}"
out_dir=benchmarks/results
mkdir -p "$out_dir" zig-out/bin
out="$out_dir/$(hostname)-$(date +%Y%m%d-%H%M%S).jsonl"

"$zig" build bench -Doptimize=ReleaseFast
gcc -O2 -Wall -o zig-out/bin/libdatachannel-bench benchmarks/libdatachannel/bench.c \
    -I"$native/include" -L"$native/lib" -ldatachannel -lpthread
(cd benchmarks/pion && go build -o ../../zig-out/bin/pion-bench .)
export LD_LIBRARY_PATH="$native/lib"

# rtc-zig runs three ways: as it ships (AES-128-GCM, RFC 9653 zero checksums
# with itself); with CRC32c on every packet, as the others use with
# themselves; and with CRC32c and ChaCha20-Poly1305, the suite unpatched
# libdatachannel negotiates, for equal work per packet.
all="rtc-bench|rtc-bench --crc32c|rtc-bench --chacha20 --crc32c|libdatachannel-bench|pion-bench"
benches="$all"

run() {
    count="$1"
    shift
    for trial in $(seq "$count"); do
        echo "$benches" | tr '|' '\n' | while read -r bench; do
            # Word splitting on $bench is intended: it carries the flag.
            line="$(timeout 300 zig-out/bin/$bench "$@" 2>/dev/null || true)"
            [ -n "$line" ] || line='{"error":"failed"}'
            echo "{\"trial\":$trial,\"args\":\"$*\",\"result\":$line}" | tee -a "$out"
        done
    done
}

{
    uname -srm
    nproc
    grep -m1 'model name' /proc/cpuinfo || true
    git rev-parse HEAD 2>/dev/null || echo "commit unknown"
    "$zig" version
    go version
} > "$out.env"

# ONLY=connect limits a run to the connection workloads.
if [ "${ONLY:-}" != connect ]; then
    run "$trials" rtt 10000
    for size in 64 256 512 1024 8192 65536 262144; do run "$trials" throughput "$size" 5 reliable; done
    for size in 64 256 1024; do run "$trials" throughput "$size" 5 unreliable; done
fi
# A fresh process per trial: cold single connection setup.
run 10 connect 1
run "$trials" connect-serial 50
for n in 10 50 100 250 500; do run "$trials" connect "$n"; done

# rtc-zig only: setup across runtime shards on one port, small-message
# latency behind 256 KiB transfers with and without message interleaving,
# and messages crossing threads through Connection.
benches="rtc-bench"
for shards in 2 4 6; do run "$trials" connect 500 "$shards"; done
run "$trials" connection-rtt 10000
for size in 64 1024; do run "$trials" connection-throughput "$size" 5; done
benches="rtc-bench|rtc-bench --no-interleaving"
run "$trials" hol 2000

echo "results: $out"
