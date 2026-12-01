#!/usr/bin/env sh
# Runs the same rtc-zig workloads on two builds, alternating trial by trial,
# and writes JSON lines labelled "before" and "after".
#
#   sh benchmarks/ab.sh <before rtc-bench> <after rtc-bench> [trials]
set -eu

before="$1"
after="$2"
trials="${3:-3}"
out="benchmarks/results/$(hostname)-$(date +%Y%m%d-%H%M%S)-ab.jsonl"
mkdir -p benchmarks/results

run() {
    for trial in $(seq "$trials"); do
        for label in before after; do
            if [ "$label" = before ]; then bin="$before"; else bin="$after"; fi
            line="$(timeout 300 "$bin" "$@" 2>/dev/null || true)"
            [ -n "$line" ] || line='{"error":"failed"}'
            echo "{\"label\":\"$label\",\"trial\":$trial,\"args\":\"$*\",\"result\":$line}" | tee -a "$out"
        done
    done
}

run rtt 10000
for size in 64 1024 8192 65536; do run throughput "$size" 5 reliable; done
run throughput 64 5 unreliable
for n in 100 500; do run connect "$n"; done
run churn 200
echo "results: $out"
