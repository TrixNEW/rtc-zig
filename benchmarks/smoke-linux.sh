#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."
P=/home/trix/rtc-bench-deps/native
gcc -O2 -Wall -o /tmp/ldc-bench benchmarks/libdatachannel/bench.c -I$P/include -L$P/lib -ldatachannel -lpthread
export LD_LIBRARY_PATH=$P/lib
(cd benchmarks/pion && go build -o /tmp/pion-bench .)
/home/trix/rtc-bench-deps/zig/zig build bench -Doptimize=ReleaseFast
for b in zig-out/bin/rtc-bench /tmp/ldc-bench /tmp/pion-bench; do
  timeout 60 $b rtt 3000 || echo "$b rtt failed"
  timeout 60 $b throughput 1024 3 || echo "$b throughput failed"
  timeout 120 $b connect 100 || echo "$b connect failed"
done
