"""Prints median (min-max) tables from a benchmarks/run-linux.sh results file.

    python3 benchmarks/summarize.py benchmarks/results/<file>.jsonl
"""

import json
import statistics
import sys
from collections import defaultdict

IMPLEMENTATIONS = ["rtc-zig", "rtc-zig-data", "rtc-zig-crc32c", "rtc-zig-chacha20", "rtc-zig-chacha20-crc32c", "libdatachannel", "pion"]
COLUMNS = {
    "rtt": ["p50_us", "p99_us", "p999_us", "cpu_us_per_round_trip"],
    "throughput": ["messages_per_second", "mib_per_second", "delivery_rate", "cpu_us_per_message"],
    "connect": ["total_ms", "p50_ms", "p99_ms", "rss_per_connection_kib", "cpu_ms_per_connection"],
    "connect-serial": ["p50_ms", "p99_ms", "max_ms"],
    "hol": ["p50_us", "p99_us", "p999_us", "sent_mib_per_second"],
    "connection-rtt": ["p50_us", "p99_us", "p999_us", "cpu_us_per_round_trip"],
    "connection-throughput": ["messages_per_second", "mib_per_second", "would_block_waits", "cpu_us_per_message"],
}

runs = defaultdict(list)
failures = defaultdict(int)
with open(sys.argv[1]) as f:
    for line in f:
        row = json.loads(line)
        result = row["result"]
        if "error" in result:
            failures[row["args"]] += 1
            continue
        runs[(row["args"], result["implementation"])].append(result)


def cell(values):
    middle = statistics.median(values)
    if len(values) == 1:
        return f"{middle:.1f}"
    return f"{middle:.1f} ({min(values):.1f}-{max(values):.1f})"


def sort_key(args):
    return [int(x) if x.isdigit() else x for x in args.split()]


for workload, columns in COLUMNS.items():
    print(f"\n{workload}")
    print(f"{'args':<28} {'implementation':<24} " + " ".join(f"{c:>28}" for c in columns) + f" {'n':>3}")
    for args in sorted({a for a, _ in runs if a.split()[0] == workload}, key=sort_key):
        for impl in IMPLEMENTATIONS:
            results = runs.get((args, impl), [])
            if not results:
                continue
            cells = [cell([r[c] for r in results]) for c in columns]
            print(f"{args:<28} {impl:<24} " + " ".join(f"{c:>28}" for c in cells) + f" {len(results):>3}")

if failures:
    print("\nfailed runs:", dict(failures))
