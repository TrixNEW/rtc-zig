# Benchmarks

Transport benchmarks run the same workloads against three implementations,
each talking to itself in one process over loopback with full DTLS and SCTP:

| Program | Implementation |
| --- | --- |
| `rtc.zig` | rtc-zig, ReleaseFast |
| `libdatachannel/bench.c` | libdatachannel v0.24.5, unpatched, on Mbed TLS 3.6.7, `-O2` |
| `pion/main.go` | Pion webrtc v4.2.26 (sctp v1.12.0) |

`micro.zig` times single operations (STUN, SDP, CRC32C, DTLS records,
in-memory SCTP).

## Running

```sh
sh benchmarks/setup-baseline.sh               # Zig 0.17.0, Mbed TLS, libdatachannel
NATIVE=~/rtc-bench-deps/native ZIG=~/rtc-bench-deps/zig/zig sh benchmarks/run-linux.sh 3
python3 benchmarks/summarize.py benchmarks/results/<file>.jsonl
sh benchmarks/ab.sh <old rtc-bench> <new rtc-bench> 3   # before/after, alternating
zig build bench -Doptimize=ReleaseFast && zig-out/bin/rtc-micro
```

Raw results are JSON lines in `results/`, with the environment next to them
in a `.env` file. Each row is one process run.

## Workloads

| Workload | What it measures |
| --- | --- |
| `rtt 10000` | 64-byte ping-pong on the reliable channel after 200 warm-up round trips; percentiles over 10 000 |
| `throughput <size> 5 reliable` | Sender keeps the send buffer full for 5 s; the receiver counts, checks sequence numbers and sizes; rates come from received messages over the receive interval |
| `throughput <size> 5 unreliable` | Same on the unordered, `maxRetransmits` 0 channel, paced by the sender's buffered amount |
| `connect 1` | One connection in a fresh process (cold), ten processes |
| `connect-serial 50` | Fifty connections one after another in one process (warm), each timed alone |
| `connect <n>` | `n` connections started together; time until every answerer has both channels open, RSS growth per peer after a 1 s settle |
| `connect <n> <shards>` | rtc-zig only, Linux: the answering side is `shards` runtimes sharing one port (`Runtime.initShards`), the offering side `shards` runtimes; each runtime has its own thread, so `2 * shards` threads |
| `hol <pings>` | rtc-zig only: 64-byte pings on the unordered channel while 256 KiB messages stream one way on the reliable one, keeping SCTP's shared send buffer from filling so no ping is refused; p50 to p99.9 |
| `connection-rtt 10000` | rtc-zig only: 64-byte ping-pong between application threads through `Connection`, each runtime polling on a thread of its own |
| `connection-throughput <size> 5` | rtc-zig only: one application thread sends through `Connection`, sleeping on `WouldBlock`; another receives and checks order |
| `churn <cycles>` | Connect and destroy one pair repeatedly in one process, sampling RSS, live Zig allocator bytes, and live libc bytes |
| `soak <seconds> <n>` | rtc-zig only: `n` connections with about 50 reliable 1 KiB and 100 small unreliable messages per second each, echoed; one connection replaced every second; reliable messages checked for loss, order, and content; memory sampled every minute |

Flags: `--crc32c` turns off RFC 9653 zero checksums, `--chacha20` prefers
ChaCha20-Poly1305, `--no-interleaving` turns off RFC 8260 message
interleaving (`rtc-zig-data` rows), `--libc-allocator` uses glibc malloc
instead of Zig's `smp_allocator`.

A connection counts as established when the answering side has opened both
`ReliableDataChannel` and `UnreliableDataChannel` and the offering side sees
both open.

## Fairness

- All three use DTLS 1.2 with ECDHE-ECDSA P-256 certificates, SCTP over DTLS,
  and in-band DCEP channels with the same reliability settings.
- Cipher suites differ by default. rtc-zig and Pion negotiate AES-128-GCM.
  Unpatched libdatachannel keeps Mbed TLS's default order and negotiates
  ChaCha20-Poly1305. The `rtc-zig-chacha20-crc32c` rows force
  ChaCha20-Poly1305 in rtc-zig for an equal-crypto comparison.
- rtc-zig talking to itself negotiates RFC 9653 zero checksums and skips
  CRC32c; Pion and libdatachannel do not with themselves. The `-crc32c` rows
  turn that off, so every packet carries a CRC32c as theirs do.
- rtc-zig and Pion both negotiate message interleaving (I-DATA) with
  themselves; libdatachannel does not.
- rtc-zig's AES-GCM is Zig's when the build targets a CPU with AES and
  carry-less multiply instructions (these runs build for the native CPU) and
  Mbed TLS's otherwise.
- Threading differs by design. rtc-zig runs one runtime per side, each on its
  own thread (two threads), except in the shard and `connection-*` rows.
  libdatachannel uses its thread pool and one socket per connection. Pion
  runs goroutines with one socket per connection.
- Sockets: rtc-zig's answering side shares one UDP socket; the offering side
  uses a dedicated socket per peer, as a client would.
- CPU time is the whole process (user plus system) over the measured window,
  divided by delivered messages or round trips. RSS is the process resident
  set from `/proc/self/statm`.
- `allocations_per_message` counts rtc-zig's Zig allocator calls only; Mbed
  TLS allocates through libc during handshakes and not per record.
- Loopback hides real network effects; the shaped-link rows below use netem
  in a private network namespace. Loss and reordering are otherwise covered
  by the deterministic simulations in the test suite.

## Results

WSL2 (Linux 6.18.58.1), AMD Ryzen 5 5500, 6 cores and 12 threads; Zig
0.17.0, Go 1.27.4. Median of 3 trials (10 for `connect 1`) with min-max in
parentheses, from `results/benchmark-host-20261130-202404.jsonl` at commit
1f253d3.

```text
rtt
args                         implementation                                 p50_us                       p99_us                      p999_us        cpu_us_per_round_trip   n
rtt 10000                    rtc-zig                              91.6 (91.4-92.7)          136.6 (130.7-138.4)          183.7 (156.5-310.0)             93.4 (93.1-97.3)   3
rtt 10000                    rtc-zig-crc32c                       91.8 (91.6-92.3)          135.6 (132.0-135.8)          171.5 (160.1-239.2)             94.1 (94.0-94.5)   3
rtt 10000                    rtc-zig-chacha20-crc32c              92.1 (91.4-92.3)          133.9 (127.9-138.9)          160.1 (157.4-164.9)             94.4 (94.1-94.8)   3
rtt 10000                    libdatachannel                    319.0 (312.4-324.1)          424.9 (400.1-447.0)          562.5 (533.0-576.2)          460.2 (452.3-465.2)   3
rtt 10000                    pion                              150.1 (146.5-152.8)          346.6 (336.5-364.1)          635.8 (610.2-700.0)          263.2 (260.3-274.0)   3

throughput
args                         implementation                    messages_per_second               mib_per_second                delivery_rate           cpu_us_per_message   n
throughput 64 5 reliable     rtc-zig                  1816234.9 (1798063.9-1856581.3)          110.9 (109.7-113.3)                1.0 (1.0-1.0)                0.9 (0.9-0.9)   3
throughput 64 5 reliable     rtc-zig-crc32c           1800996.8 (1796253.6-1801562.4)          109.9 (109.6-110.0)                1.0 (1.0-1.0)                1.0 (0.9-1.0)   3
throughput 64 5 reliable     rtc-zig-chacha20-crc32c  1507441.3 (1500054.5-1513463.2)             92.0 (91.6-92.4)                1.0 (1.0-1.0)                1.2 (1.2-1.2)   3
throughput 64 5 reliable     libdatachannel              23908.7 (22940.3-40572.6)                1.5 (1.4-2.5)                1.0 (1.0-1.0)           142.1 (61.1-146.2)   3
throughput 64 5 reliable     pion                     427838.2 (351527.2-453050.2)             26.1 (21.5-27.7)                1.0 (1.0-1.0)               9.8 (9.5-10.1)   3
throughput 64 5 unreliable   rtc-zig                  1850006.5 (1842445.4-1853687.9)          112.9 (112.5-113.1)                1.0 (1.0-1.0)                0.9 (0.9-0.9)   3
throughput 64 5 unreliable   rtc-zig-crc32c           1795131.8 (1766607.4-1808134.4)          109.6 (107.8-110.4)                1.0 (1.0-1.0)                0.9 (0.9-1.0)   3
throughput 64 5 unreliable   rtc-zig-chacha20-crc32c  1480635.7 (1445066.4-1498088.3)             90.4 (88.2-91.4)                1.0 (1.0-1.0)                1.2 (1.2-1.2)   3
throughput 64 5 unreliable   libdatachannel              26227.5 (23504.3-26913.9)                1.6 (1.4-1.6)                1.0 (1.0-1.0)          126.9 (121.6-146.4)   3
throughput 64 5 unreliable   pion                     482048.5 (479837.1-487375.8)             29.4 (29.3-29.7)                1.0 (1.0-1.0)                9.3 (9.2-9.3)   3
throughput 256 5 reliable    rtc-zig                  613299.5 (610174.8-615121.2)          149.7 (149.0-150.2)                1.0 (1.0-1.0)                2.8 (2.8-2.8)   3
throughput 256 5 reliable    rtc-zig-crc32c           603750.6 (597332.3-607398.8)          147.4 (145.8-148.3)                1.0 (1.0-1.0)                2.9 (2.9-2.9)   3
throughput 256 5 reliable    rtc-zig-chacha20-crc32c  494822.0 (482445.4-495328.2)          120.8 (117.8-120.9)                1.0 (1.0-1.0)                3.5 (3.5-3.5)   3
throughput 256 5 reliable    libdatachannel              29367.5 (29310.6-58828.6)               7.2 (7.2-14.4)                1.0 (1.0-1.0)           112.4 (36.6-112.9)   3
throughput 256 5 reliable    pion                     168846.8 (168517.4-170474.3)             41.2 (41.1-41.6)                1.0 (1.0-1.0)             24.9 (24.9-24.9)   3
throughput 256 5 unreliable  rtc-zig                  615158.6 (613655.3-627560.9)          150.2 (149.8-153.2)                1.0 (1.0-1.0)                2.8 (2.8-2.8)   3
throughput 256 5 unreliable  rtc-zig-crc32c           607799.0 (606915.8-609515.4)          148.4 (148.2-148.8)                1.0 (1.0-1.0)                2.8 (2.8-2.8)   3
throughput 256 5 unreliable  rtc-zig-chacha20-crc32c  496212.0 (486421.2-501557.6)          121.1 (118.8-122.5)                1.0 (1.0-1.0)                3.5 (3.5-3.5)   3
throughput 256 5 unreliable  libdatachannel              60881.9 (49352.9-74140.2)             14.9 (12.0-18.1)                1.0 (1.0-1.0)             34.0 (27.3-48.2)   3
throughput 256 5 unreliable  pion                     172338.7 (170751.5-176507.3)             42.1 (41.7-43.1)                1.0 (1.0-1.0)             24.3 (23.9-24.6)   3
throughput 512 5 reliable    rtc-zig                  313263.7 (312127.3-314855.7)          153.0 (152.4-153.7)                1.0 (1.0-1.0)                5.4 (5.4-5.5)   3
throughput 512 5 reliable    rtc-zig-crc32c           307931.1 (292961.1-309210.7)          150.4 (143.0-151.0)                1.0 (1.0-1.0)                5.6 (5.5-5.8)   3
throughput 512 5 reliable    rtc-zig-chacha20-crc32c  256312.7 (253132.8-258204.0)          125.2 (123.6-126.1)                1.0 (1.0-1.0)                6.7 (6.7-6.8)   3
throughput 512 5 reliable    libdatachannel              28952.3 (28728.5-44296.4)             14.1 (14.0-21.6)                1.0 (1.0-1.0)           110.6 (45.6-111.5)   3
throughput 512 5 reliable    pion                        92109.9 (91562.3-92770.7)             45.0 (44.7-45.3)                1.0 (1.0-1.0)             45.4 (45.0-46.3)   3
throughput 1024 5 reliable   rtc-zig                  162747.7 (160645.5-163752.1)          158.9 (156.9-159.9)                1.0 (1.0-1.0)             10.6 (10.6-10.8)   3
throughput 1024 5 reliable   rtc-zig-crc32c           156402.4 (154101.4-158342.4)          152.7 (150.5-154.6)                1.0 (1.0-1.0)             10.9 (10.8-11.1)   3
throughput 1024 5 reliable   rtc-zig-chacha20-crc32c  129090.8 (127369.1-130821.7)          126.1 (124.4-127.8)                1.0 (1.0-1.0)             13.2 (13.2-13.2)   3
throughput 1024 5 reliable   libdatachannel              27912.3 (21957.7-28531.5)             27.3 (21.4-27.9)                1.0 (1.0-1.0)            69.1 (68.6-142.1)   3
throughput 1024 5 reliable   pion                        48501.7 (47853.4-48711.0)             47.4 (46.7-47.6)                1.0 (1.0-1.0)             86.6 (85.6-86.8)   3
throughput 1024 5 unreliable rtc-zig                  159233.9 (158907.6-161657.1)          155.5 (155.2-157.9)                1.0 (1.0-1.0)             10.7 (10.6-10.7)   3
throughput 1024 5 unreliable rtc-zig-crc32c           157054.3 (156027.0-159389.9)          153.4 (152.4-155.7)                1.0 (1.0-1.0)             10.8 (10.7-10.9)   3
throughput 1024 5 unreliable rtc-zig-chacha20-crc32c  130557.9 (129506.7-130756.2)          127.5 (126.5-127.7)                1.0 (1.0-1.0)             13.2 (13.1-13.2)   3
throughput 1024 5 unreliable libdatachannel              22572.4 (21775.9-24542.5)             22.0 (21.3-24.0)                1.0 (1.0-1.0)          139.4 (120.0-145.4)   3
throughput 1024 5 unreliable pion                        50551.3 (50052.0-51207.5)             49.4 (48.9-50.0)                1.0 (1.0-1.0)             82.7 (82.4-84.4)   3
throughput 8192 5 reliable   rtc-zig                     21447.8 (21405.3-21609.4)          167.6 (167.2-168.8)                1.0 (1.0-1.0)             80.3 (80.1-81.1)   3
throughput 8192 5 reliable   rtc-zig-crc32c              21405.5 (21167.7-21539.2)          167.2 (165.4-168.3)                1.0 (1.0-1.0)             81.7 (81.2-81.8)   3
throughput 8192 5 reliable   rtc-zig-chacha20-crc32c     17626.1 (17609.4-17656.0)          137.7 (137.6-137.9)                1.0 (1.0-1.0)           100.1 (99.7-100.2)   3
throughput 8192 5 reliable   libdatachannel                 4007.5 (3963.1-4167.7)             31.3 (31.0-32.6)                1.0 (1.0-1.0)          707.3 (470.4-707.6)   3
throughput 8192 5 reliable   pion                           5930.7 (5779.8-5944.6)             46.3 (45.2-46.4)                1.0 (1.0-1.0)          699.3 (684.6-703.8)   3
throughput 65536 5 reliable  rtc-zig                        2479.9 (2476.2-2538.9)          155.0 (154.8-158.7)                1.0 (1.0-1.0)          691.7 (690.6-702.3)   3
throughput 65536 5 reliable  rtc-zig-crc32c                 2431.4 (2414.4-2491.4)          152.0 (150.9-155.7)                1.0 (1.0-1.0)          703.6 (701.5-712.9)   3
throughput 65536 5 reliable  rtc-zig-chacha20-crc32c        1964.7 (1960.5-2005.3)          122.8 (122.5-125.3)                1.0 (1.0-1.0)          882.6 (875.5-893.7)   3
throughput 65536 5 reliable  libdatachannel                    495.9 (478.2-571.4)             31.0 (29.9-35.7)                1.0 (1.0-1.0)       5470.5 (3532.5-5665.7)   3
throughput 65536 5 reliable  pion                              839.1 (838.7-886.9)             52.4 (52.4-55.4)                1.0 (1.0-1.0)       4899.8 (4634.2-4912.4)   3
throughput 262144 5 reliable rtc-zig                           643.6 (624.0-652.1)          160.9 (156.0-163.0)                1.0 (1.0-1.0)       2682.5 (2673.5-2762.2)   3
throughput 262144 5 reliable rtc-zig-crc32c                    642.1 (636.5-644.8)          160.5 (159.1-161.2)                1.0 (1.0-1.0)       2707.6 (2700.3-2722.0)   3
throughput 262144 5 reliable rtc-zig-chacha20-crc32c           524.9 (524.1-527.9)          131.2 (131.0-132.0)                1.0 (1.0-1.0)       3369.8 (3354.1-3373.3)   3
throughput 262144 5 reliable libdatachannel                    136.0 (114.6-155.5)             34.0 (28.6-38.9)                1.0 (1.0-1.0)    14347.4 (12529.6-23610.0)   3
throughput 262144 5 reliable pion                              243.2 (239.9-247.6)             60.8 (60.0-61.9)                1.0 (1.0-1.0)    16759.2 (16505.2-16882.8)   3

connect
args                         implementation                               total_ms                       p50_ms                       p99_ms       rss_per_connection_kib        cpu_ms_per_connection   n
connect 1                    rtc-zig                                 2.4 (2.3-3.7)                2.0 (1.9-2.3)                2.0 (1.9-2.3)          398.0 (398.0-398.0)                2.5 (2.4-3.0)  10
connect 1                    rtc-zig-crc32c                          2.4 (2.3-3.5)                2.0 (2.0-2.1)                2.0 (2.0-2.1)          398.0 (398.0-400.0)                2.6 (2.4-2.7)  10
connect 1                    rtc-zig-chacha20-crc32c                 2.4 (2.3-3.5)                2.0 (2.0-2.2)                2.0 (2.0-2.2)          399.0 (398.0-400.0)                2.5 (2.4-2.7)  10
connect 1                    libdatachannel                        10.1 (9.5-60.1)               8.2 (7.6-58.1)               8.2 (7.6-58.1)       1841.0 (1794.0-1886.0)             16.9 (15.7-87.0)  10
connect 1                    pion                                    4.3 (4.1-4.7)                3.7 (3.4-4.0)                3.7 (3.4-4.0)       2395.0 (2292.0-2568.0)                7.2 (7.0-8.0)  10
connect 10                   rtc-zig                              12.1 (11.1-12.3)              10.6 (9.4-10.6)              10.7 (9.6-10.8)             74.2 (74.0-74.4)                1.4 (1.3-1.4)   3
connect 10                   rtc-zig-crc32c                       11.1 (11.0-12.1)              10.0 (9.7-10.6)              10.2 (9.9-10.7)             73.8 (73.4-74.0)                1.4 (1.3-1.4)   3
connect 10                   rtc-zig-chacha20-crc32c              11.0 (11.0-12.1)              10.0 (9.7-10.6)              10.1 (9.9-10.9)             73.8 (73.2-73.8)                1.4 (1.4-1.4)   3
connect 10                   libdatachannel                       76.1 (59.4-77.6)             13.0 (13.0-58.8)             59.9 (15.7-62.4)          424.0 (418.4-425.0)             25.0 (19.2-25.0)   3
connect 10                   pion                                 17.9 (16.9-18.1)             13.0 (12.8-13.5)             14.7 (14.5-16.0)          609.2 (607.2-621.8)                9.1 (9.0-9.3)   3
connect 50                   rtc-zig                              47.5 (46.7-50.9)             45.6 (44.0-48.4)             46.6 (45.4-49.5)             43.2 (43.0-43.2)                1.3 (1.2-1.3)   3
connect 50                   rtc-zig-crc32c                       47.6 (46.7-49.6)             44.5 (44.2-46.5)             45.6 (45.4-47.8)             43.3 (43.2-43.3)                1.2 (1.2-1.2)   3
connect 50                   rtc-zig-chacha20-crc32c              46.7 (45.7-50.5)             44.3 (43.2-48.5)             45.6 (44.4-49.5)             42.8 (42.6-43.0)                1.2 (1.2-1.2)   3
connect 50                   libdatachannel                    166.6 (165.3-171.6)             31.5 (13.9-34.2)             79.7 (79.6-81.1)          257.4 (256.7-257.4)             19.0 (18.7-19.9)   3
connect 50                   pion                                 60.5 (60.4-65.6)             16.5 (16.0-43.1)             51.0 (45.4-52.3)          306.4 (306.2-316.2)                6.0 (6.0-6.1)   3
connect 100                  rtc-zig                           108.4 (108.0-122.8)          104.2 (104.0-118.0)          106.9 (106.5-121.2)             38.9 (38.9-39.1)                1.2 (1.2-1.2)   3
connect 100                  rtc-zig-crc32c                    105.8 (103.3-107.2)           101.8 (99.2-103.3)          104.5 (102.0-105.8)             39.0 (39.0-39.1)                1.2 (1.2-1.2)   3
connect 100                  rtc-zig-chacha20-crc32c           109.6 (109.6-126.8)          105.6 (105.1-122.2)          108.0 (107.8-125.0)             38.5 (38.4-38.6)                1.2 (1.2-1.2)   3
connect 100                  libdatachannel                    284.4 (275.7-298.0)             28.2 (19.3-38.1)             92.4 (82.5-95.3)          234.5 (234.3-234.9)             18.4 (17.2-18.9)   3
connect 100                  pion                              116.4 (116.1-124.3)             17.0 (10.7-50.6)            55.1 (45.4-103.1)          270.2 (262.7-280.3)                5.5 (5.5-6.3)   3
connect 250                  rtc-zig                           243.9 (238.5-253.7)          196.3 (193.0-201.4)          241.0 (233.2-251.1)             36.4 (36.4-36.5)                1.2 (1.2-1.3)   3
connect 250                  rtc-zig-crc32c                    234.2 (234.1-237.1)          192.8 (191.2-194.7)          231.1 (230.7-233.4)             36.4 (36.4-36.5)                1.2 (1.2-1.2)   3
connect 250                  rtc-zig-chacha20-crc32c           250.7 (222.9-262.9)          196.2 (188.0-206.2)          248.1 (219.9-259.8)             36.1 (36.0-36.1)                1.2 (1.2-1.2)   3
connect 250                  libdatachannel                    621.0 (589.0-644.0)             63.0 (61.8-63.0)             92.4 (89.2-97.7)          221.1 (220.9-221.3)             17.9 (17.8-18.7)   3
connect 250                  pion                              201.5 (193.5-201.8)               4.9 (4.8-36.9)             65.7 (36.7-84.1)          250.9 (243.4-257.8)                5.2 (4.9-5.3)   3
connect 500                  rtc-zig                           407.2 (388.4-447.2)          330.4 (326.2-332.8)          403.0 (385.2-444.2)             35.9 (35.8-35.9)                1.2 (1.2-1.2)   3
connect 500                  rtc-zig-crc32c                    411.9 (399.1-420.2)          330.1 (326.8-339.2)          408.6 (395.7-416.7)             35.9 (35.9-35.9)                1.2 (1.2-1.2)   3
connect 500                  rtc-zig-chacha20-crc32c           402.2 (400.5-410.3)          332.0 (328.8-335.4)          398.4 (397.7-406.9)             35.4 (35.3-35.4)                1.2 (1.2-1.2)   3
connect 500                  libdatachannel                 1203.8 (1196.3-1207.9)             64.5 (63.4-65.7)            95.8 (90.4-100.1)          216.2 (216.0-216.2)             18.5 (18.4-18.7)   3
connect 500                  pion                              342.4 (340.4-369.7)            81.7 (41.2-208.6)          180.1 (151.9-305.9)          237.7 (229.2-239.7)                5.3 (5.0-5.4)   3
connect 500 2                rtc-zig                           366.7 (276.0-380.6)          216.4 (204.1-218.4)          321.9 (273.6-362.4)             36.1 (35.9-36.3)                1.3 (1.3-1.3)   3
connect 500 4                rtc-zig                           374.2 (364.5-415.0)          151.3 (148.8-152.8)          330.9 (298.9-375.7)             36.9 (36.8-37.0)                1.4 (1.4-1.4)   3
connect 500 6                rtc-zig                           366.1 (349.9-395.0)          127.8 (121.6-140.4)          290.4 (283.8-360.0)             37.9 (37.8-38.0)                1.6 (1.6-1.7)   3

connect-serial
args                         implementation                                 p50_ms                       p99_ms                       max_ms   n
connect-serial 50            rtc-zig                                 1.6 (1.5-1.6)                1.8 (1.7-1.8)                2.1 (1.8-2.1)   3
connect-serial 50            rtc-zig-crc32c                          1.6 (1.5-1.6)                1.8 (1.8-1.9)                1.8 (1.8-1.9)   3
connect-serial 50            rtc-zig-chacha20-crc32c                 1.6 (1.6-1.6)                1.8 (1.7-1.9)                2.0 (2.0-2.1)   3
connect-serial 50            libdatachannel                          7.2 (7.1-7.3)             56.8 (56.7-57.5)             57.4 (57.1-57.8)   3
connect-serial 50            pion                                    3.1 (3.0-3.2)                4.0 (3.9-4.2)                4.7 (4.5-4.9)   3

hol
args                         implementation                                 p50_us                       p99_us                      p999_us          sent_mib_per_second   n
hol 2000                     rtc-zig                        2979.8 (2950.9-3031.2)       4472.9 (4429.5-4543.1)       4736.2 (4543.4-4762.7)          170.0 (168.4-172.2)   3
hol 2000                     rtc-zig-data                   2966.7 (2944.3-3019.1)       4503.7 (4421.1-4558.5)       4811.6 (4508.3-4834.4)          170.8 (168.5-172.9)   3

connection-rtt
args                         implementation                                 p50_us                       p99_us                      p999_us        cpu_us_per_round_trip   n
connection-rtt 10000         rtc-zig                           218.9 (216.0-220.1)          299.4 (290.1-307.1)          373.3 (334.5-385.3)          211.8 (211.8-213.5)   3

connection-throughput
args                         implementation                    messages_per_second               mib_per_second            would_block_waits           cpu_us_per_message   n
connection-throughput 64 5   rtc-zig                  2108665.0 (2061629.0-2114862.8)          128.7 (125.8-129.1)       3432.0 (3425.0-3494.0)                1.0 (1.0-1.0)   3
connection-throughput 1024 5 rtc-zig                  183217.7 (179343.5-185139.9)          178.9 (175.1-180.8)       4365.0 (4314.0-4466.0)             11.4 (11.2-11.5)   3
```

Connection rows: all `n` pairs are set up at once, on the runtimes' own
threads while they poll, and each latency runs from that pair's offer to
both channels being open, so p50 includes the wait behind the pairs set up
before it. Pion's and libdatachannel's harnesses time each connection from
its own start in a goroutine or thread, so compare `total_ms` across
implementations, not `p50_ms`.

At commit 1f253d3, messages longer than one packet cost about 9 (8 KiB) to
14 (64 KiB) Zig allocations each on the I-DATA receive path; commit 239a393
reuses the reassembly buffer and brings that back to 1.0 with the same
throughput (8 KiB 165 MiB/s, 64 KiB 151, 256 KiB 156;
`results/benchmark-host-20261130-fragmented-after-buffer-reuse.jsonl`).

### Head-of-line blocking

On loopback the link is faster than the CPU, so a ping waits only behind
data already in flight: about 3 ms p50 with or without interleaving (`hol`
rows above). On a constrained link the difference is the full transmission
time of the large message. netem in a private namespace, `delay 10ms rate
20mbit` (20 ms round trip), `hol 300`, two trials each
(`results/benchmark-host-20261130-hol-netem-20mbit.jsonl`):

| Queue | Mode | p50 (ms) | p95 | p99 | p99.9 |
| --- | --- | ---: | ---: | ---: | ---: |
| 40 packets | I-DATA | 27-28 | 32-35 | 42 | 43-48 |
| 40 packets | DATA | 187-190 | 208 | 219-264 | 232-350 |
| 200 packets | I-DATA | 87-90 | 107-108 | 109-111 | 109-125 |
| 200 packets | DATA | 107-108 | 198-199 | 209-211 | 212-218 |

With the deep queue most of the remaining delay is the queue itself, which
interleaving cannot remove. Messages on the same stream still wait for each
other in order; only other streams get past a large message.

### Cross-thread access

`connection-rtt` p50 is 219 us against 92 us for `rtt`: each round trip
adds four handoffs between an application thread and a runtime thread, each
a futex or eventfd wakeup. `connection-throughput` is higher than the
single-thread `throughput` rows (2.1 M 64-byte messages/s, 179 MiB/s at
1 KiB) because the application threads and both runtimes run in parallel;
the sender slept on `WouldBlock` 3400 to 4500 times in 5 s.

### Shards

The 500-connection rows finish in about 370 ms with 2, 4, or 6 shards
against 407 ms with one runtime, while p50 drops from 330 to 128 ms. Both
sides of every pair run in one process on a 6-core host, so the offering
side's handshakes compete with the answering shards. A run of 1000
connections taken while two soaks were running scaled further, from 970 to
1650, 2370, and 2510 connections per second at 1, 2, 4, and 6 shards, with
CPU per connection rising from 1.6 to 2.3 ms as the 12 hardware threads
filled (`results/benchmark-host-20261130-connect-1000-shards.txt`). A
harness with client and server in separate processes on separate cores was
not built, so scaling past this host's core count is untested.

### Before and after

The original implementation (927dfb5) against commit 1f253d3 as shipped
(interleaving on, zero checksums on), run alternately, three trials each,
medians (`results/benchmark-host-20261130-201400-ab.jsonl`):

| Workload | 927dfb5 | 1f253d3 | Change |
| --- | ---: | ---: | ---: |
| Round trip, 64 B, p50 / p99 (us) | 90.1 / 137.0 | 90.4 / 136.6 | none |
| Reliable 64 B (messages/s) | 1377 k | 1882 k | +37% |
| Unreliable 64 B (messages/s) | 1339 k | 1831 k | +37% |
| Reliable 1 KiB (messages/s) | 154 k | 160 k | +4% |
| Reliable 8 KiB (MiB/s) | 164 | 169 | +3% |
| Reliable 64 KiB (MiB/s) | 152 | 156 | +3% |
| CPU per 1 KiB message (us) | 10.9 | 10.7 | -2% |
| 100 concurrent connections (ms) | 109 | 105 | -4% |
| 500 concurrent connections (ms) | 396 | 414 | +4% |
| Memory per peer at 500 (KiB) | 35.5 | 35.8 | +1% |
| RSS after 200 churn cycles (KiB) | 3680 | 3188 | -13% |

The 64-byte gain comes from SACK processing: every SACK used to scan the
whole retransmission queue for reneged chunks even with no gap blocks,
which was 36% of the profile with thousands of small chunks in flight. The
connection rows are within run-to-run spread.

### Soak and memory

`soak <seconds> 50` keeps 50 connections busy (about 50 reliable 1 KiB and
100 small unreliable messages per second each, echoed) and replaces one
connection every second. Each minute it samples RSS and its breakdown from
`/proc/self/smaps_rollup` (anonymous, huge pages, file), live bytes in the
Zig allocator, in libc malloc, and in Mbed TLS (`rtc.dtls.nativeAllocatedBytes`,
counted through the `MBEDTLS_PLATFORM_*_MACRO` hooks).

| Run | Length | THP | Allocator | RSS (MiB) | AnonHugePages | Zig live (MiB) | Mbed TLS live (KiB) |
| --- | ---: | --- | --- | ---: | ---: | ---: | ---: |
| `soak-madvise-2100` | 35 min | madvise | `smp_allocator` | 10.8 → 13.1 | 0 | 2.2 → 2.5 | 949 → 949 |
| `soak-always-smp-3600` | 60 min | always | `smp_allocator` | 10.3 → 18.2 | 6 MiB | 2.2 → 2.5 | 949 → 949 |
| `soak-always-libc-3600` | 60 min | always | libc malloc | 7.2 → 7.9 | 0 | 2.2 → 2.5 | 949 → 949 |

All three: 9293 connections replaced in total, 22.6 million reliable
messages, none lost, reordered, or corrupted, and no connection failures.

The unexplained growth in the earlier 30-minute soak (9 to 18 MiB with flat
live allocations) reproduces with transparent huge pages set to `always`, as
the WSL2 kernel it ran on was likely configured: the benchmark's Zig
`smp_allocator` keeps its memory in large mappings that khugepaged promotes
to 2 MiB pages, adding RSS in 2 MiB steps without any allocation. The rest of
the difference is the allocator's own retention, which grows in steps as its
slabs fill and is never returned. With glibc malloc the same workload stays
near 7 to 8 MiB. rtc-zig's own live bytes rise only while its bounded STUN
transaction table fills (16 384 entries, about 25 minutes at this churn) and
are flat after; Mbed TLS and libc allocations are flat throughout. No leak
was found, but the growth comes from the allocator the application chooses,
and with THP set to `always` it should expect a few MiB of huge pages per
allocator.

### Earlier results

The previous pass's comparison (`results/benchmark-host-20261128-*.jsonl`)
and its soaks (`benchmark-host-20261128-192437-soak.jsonl`, 7000 s;
`benchmark-host-20261129-soak-3600.jsonl`, 3600 s) are kept for reference;
the 30-minute run with the unexplained growth is
`benchmark-host-20261128-190036-soak.jsonl`.
