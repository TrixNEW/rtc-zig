#!/usr/bin/env sh
# Builds and runs every transport benchmark on Linux and writes JSON lines to
# benchmarks/results/<host>-<date>.jsonl.
#
#   NATIVE=<libdatachannel prefix> ZIG=<zig 0.17.0> sh benchmarks/run-linux.sh [trials]
#
# NATIVE must contain include/rtc/rtc.h and lib/libdatachannel.so built from
# unpatched v0.24.5 (see benchmarks/README.md). Pion is built with Go.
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

run() {
    for trial in $(seq "$trials"); do
        for bench in rtc-bench libdatachannel-bench pion-bench; do
            line="$(timeout 300 "zig-out/bin/$bench" "$@" 2>/dev/null || true)"
            [ -n "$line" ] || line='{"error":"failed"}'
            echo "{\"trial\":$trial,\"args\":\"$*\",\"result\":$line}" | tee -a "$out"
        done
    done
}

run rtt 10000
for size in 64 256 512 1024 8192 65536; do run throughput "$size" 5 reliable; done
for size in 64 256 1024; do run throughput "$size" 5 unreliable; done
for n in 1 10 50 100 250 500; do run connect "$n"; done

echo "results: $out"
