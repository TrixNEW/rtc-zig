"""Prints median-of-trials tables from a benchmarks/run-linux.sh results file.

    python3 benchmarks/summarize.py benchmarks/results/<file>.jsonl
"""

import json
import statistics
import sys
from collections import defaultdict

IMPLEMENTATIONS = ["rtc-zig", "libdatachannel", "pion"]
COLUMNS = {
    "rtt": ["p50_us", "p99_us", "p999_us", "cpu_us_per_round_trip"],
    "throughput": ["messages_per_second", "mib_per_second", "delivery_rate", "cpu_us_per_message"],
    "connect": ["total_ms", "p50_ms", "p99_ms", "rss_per_connection_kib", "cpu_ms_per_connection"],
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

for workload, columns in COLUMNS.items():
    print(f"\n{workload}")
    print(f"{'args':<28} {'implementation':<15} " + " ".join(f"{c:>22}" for c in columns) + f" {'trials':>6}")
    for args in sorted({a for a, _ in runs if a.startswith(workload)}, key=lambda a: [int(x) if x.isdigit() else x for x in a.split()]):
        for impl in IMPLEMENTATIONS:
            results = runs.get((args, impl), [])
            if not results:
                continue
            values = [statistics.median(r[c] for r in results) for c in columns]
            print(f"{args:<28} {impl:<15} " + " ".join(f"{v:>22.2f}" for v in values) + f" {len(results):>6}")

if failures:
    print("\nfailed runs:", dict(failures))
