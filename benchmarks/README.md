# Benchmarks

Transport benchmarks run the same workloads against three implementations,
each talking to itself in one process over loopback with full DTLS and SCTP:

| Program | Implementation |
| --- | --- |
| `rtc.zig` | rtc-zig, ReleaseFast |
| `libdatachannel/bench.c` | libdatachannel v0.24.5, unpatched, on Mbed TLS 3.6.7, `-O2` |
| `pion/main.go` | Pion webrtc v4.2.26 |

`micro.zig` times single operations (STUN, SDP, CRC32C, DTLS records,
in-memory SCTP).

## Running

```sh
sh benchmarks/setup-baseline.sh               # Zig 0.17.0, Mbed TLS, libdatachannel
NATIVE=~/rtc-bench-deps/native ZIG=~/rtc-bench-deps/zig/zig sh benchmarks/run-linux.sh 3
python3 benchmarks/summarize.py benchmarks/results/<file>.jsonl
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
| `hol 2000` | rtc-zig only: 64-byte pings on the unordered channel while 256 KiB messages stream one way on the reliable one; shows the head-of-line blocking left by the lack of I-DATA |
| `churn <cycles>` | Connect and destroy one pair repeatedly in one process, sampling RSS, live Zig allocator bytes, and live libc bytes |
| `soak <seconds> <n>` | rtc-zig only: `n` connections with about 50 reliable 1 KiB and 100 small unreliable messages per second each, echoed; one connection is closed and replaced every second; reliable messages are checked for loss, order, and content; samples every minute |

A connection counts as established when the answering side has opened both
`ReliableDataChannel` and `UnreliableDataChannel` and the offering side sees
both open.

## Fairness

- All three use DTLS 1.2 with ECDHE-ECDSA P-256 certificates, SCTP over DTLS,
  and in-band DCEP channels with the same reliability settings.
- Cipher suites differ by default. rtc-zig and Pion negotiate
  AES-128-GCM. Unpatched libdatachannel keeps Mbed TLS's default order and
  negotiates ChaCha20-Poly1305. The `rtc-zig-chacha20-crc32c` rows force
  ChaCha20-Poly1305 in rtc-zig for an equal-crypto comparison.
- rtc-zig talking to itself negotiates RFC 9653 zero checksums and skips
  CRC32c; Pion and libdatachannel do not with themselves. The `-crc32c` rows
  turn that off, so every packet carries a CRC32c as theirs do. Compare those
  rows with the others.
- rtc-zig's AES-GCM is Zig's when the build targets a CPU with AES and
  carry-less multiply instructions (these runs build for the native CPU) and
  Mbed TLS's otherwise.
- Threading differs by design. rtc-zig runs one runtime per side, each on its
  own thread (two threads), except in the shard rows. libdatachannel uses its
  thread pool and one socket per connection. Pion runs goroutines with one
  socket per connection.
- Sockets: rtc-zig's answering side shares one UDP socket; the offering side
  uses a dedicated socket per peer, as a client would.
- CPU time is the whole process (user plus system) over the measured window,
  divided by delivered messages or round trips. RSS is the process resident
  set from `/proc/self/statm`.
- `allocations_per_message` counts rtc-zig's Zig allocator calls only; Mbed
  TLS allocates through libc during handshakes and not per record.
- Loopback hides real network effects (loss, reordering, path MTU). Lossy and
  reordering conditions are covered by the deterministic simulations in the
  test suite rather than by these numbers.

## Results

WSL2 (Linux 6.18.58.1), AMD Ryzen 5 5500, 12 threads; Zig 0.17.0, Go
1.27.4; commit 5b2151e; host load average about 1 during the run. Median of
trials with min-max in parentheses, from `results/benchmark-host-20261128-190036.jsonl`.

```text
rtt
args                         implementation                                 p50_us                       p99_us                      p999_us        cpu_us_per_round_trip   n
rtt 10000                    rtc-zig                              94.6 (90.3-96.0)          141.1 (136.8-144.0)          185.9 (182.2-186.7)             91.0 (90.8-91.4)   3
rtt 10000                    rtc-zig-crc32c                       91.1 (90.2-95.2)          135.8 (128.4-141.7)          168.2 (160.3-184.9)             91.0 (90.8-91.1)   3
rtt 10000                    rtc-zig-chacha20-crc32c              91.0 (90.6-95.3)          132.0 (131.9-139.2)          177.6 (166.0-186.2)             91.3 (91.3-91.4)   3
rtt 10000                    libdatachannel                    324.7 (320.9-336.5)          422.6 (416.3-434.8)          469.7 (467.1-475.2)          456.0 (453.5-456.6)   3
rtt 10000                    pion                              158.4 (158.4-167.3)          331.7 (317.7-375.9)          640.7 (591.9-724.5)          264.8 (262.0-275.5)   3

throughput
args                         implementation                    messages_per_second               mib_per_second                delivery_rate           cpu_us_per_message   n
throughput 64 5 reliable     rtc-zig                  1316198.4 (1305386.4-1331229.5)             80.3 (79.7-81.3)                1.0 (1.0-1.0)                1.1 (1.1-1.1)   3
throughput 64 5 reliable     rtc-zig-crc32c           1303623.9 (1265164.9-1320726.3)             79.6 (77.2-80.6)                1.0 (1.0-1.0)                1.1 (1.1-1.1)   3
throughput 64 5 reliable     rtc-zig-chacha20-crc32c  1193806.7 (1188315.8-1241035.3)             72.9 (72.5-75.7)                1.0 (1.0-1.0)                1.2 (1.2-1.2)   3
throughput 64 5 reliable     libdatachannel              21234.5 (21145.7-30084.0)                1.3 (1.3-1.8)                1.0 (1.0-1.0)           149.1 (86.5-153.4)   3
throughput 64 5 reliable     pion                     484650.6 (331794.8-639976.1)             29.6 (20.3-39.1)                1.0 (1.0-1.0)                9.6 (9.6-9.6)   3
throughput 64 5 unreliable   rtc-zig                  1309601.8 (1283962.2-1310388.8)             79.9 (78.4-80.0)                1.0 (1.0-1.0)                1.1 (1.1-1.1)   3
throughput 64 5 unreliable   rtc-zig-crc32c           1276168.5 (1275393.5-1311275.3)             77.9 (77.8-80.0)                1.0 (1.0-1.0)                1.1 (1.1-1.1)   3
throughput 64 5 unreliable   rtc-zig-chacha20-crc32c  1194545.1 (1147974.5-1216767.9)             72.9 (70.1-74.3)                1.0 (1.0-1.0)                1.2 (1.2-1.2)   3
throughput 64 5 unreliable   libdatachannel              19645.5 (19407.1-24473.0)                1.2 (1.2-1.5)                1.0 (1.0-1.0)          162.9 (134.2-167.5)   3
throughput 64 5 unreliable   pion                     434202.1 (412657.9-447665.1)             26.5 (25.2-27.3)                1.0 (1.0-1.0)               9.5 (9.3-10.1)   3
throughput 256 5 reliable    rtc-zig                  517803.7 (505819.8-529393.6)          126.4 (123.5-129.2)                1.0 (1.0-1.0)                3.0 (3.0-3.0)   3
throughput 256 5 reliable    rtc-zig-crc32c           507016.4 (500858.2-522064.7)          123.8 (122.3-127.5)                1.0 (1.0-1.0)                3.0 (3.0-3.1)   3
throughput 256 5 reliable    rtc-zig-chacha20-crc32c  439473.4 (437552.9-445685.9)          107.3 (106.8-108.8)                1.0 (1.0-1.0)                3.6 (3.6-3.6)   3
throughput 256 5 reliable    libdatachannel              26293.7 (25260.3-27443.8)                6.4 (6.2-6.7)                1.0 (1.0-1.0)          121.3 (107.2-122.6)   3
throughput 256 5 reliable    pion                     164176.4 (162308.7-168118.5)             40.1 (39.6-41.0)                1.0 (1.0-1.0)             24.6 (24.3-24.7)   3
throughput 256 5 unreliable  rtc-zig                  498116.3 (487109.2-502067.2)          121.6 (118.9-122.6)                1.0 (1.0-1.0)                3.0 (3.0-3.0)   3
throughput 256 5 unreliable  rtc-zig-crc32c           499738.8 (489257.1-508931.3)          122.0 (119.4-124.3)                1.0 (1.0-1.0)                3.0 (3.0-3.1)   3
throughput 256 5 unreliable  rtc-zig-chacha20-crc32c  436545.5 (436291.8-441531.6)          106.6 (106.5-107.8)                1.0 (1.0-1.0)                3.6 (3.6-3.6)   3
throughput 256 5 unreliable  libdatachannel              25530.1 (24313.2-25921.4)                6.2 (5.9-6.3)                1.0 (1.0-1.0)          120.5 (117.4-131.6)   3
throughput 256 5 unreliable  pion                     168142.0 (162153.5-255428.7)             41.0 (39.6-62.4)                1.0 (1.0-1.0)             24.5 (24.3-24.7)   3
throughput 512 5 reliable    rtc-zig                  271977.5 (268647.8-282137.2)          132.8 (131.2-137.8)                1.0 (1.0-1.0)                5.6 (5.6-5.7)   3
throughput 512 5 reliable    rtc-zig-crc32c           280494.6 (250385.0-281791.3)          137.0 (122.3-137.6)                1.0 (1.0-1.0)                5.7 (5.7-6.2)   3
throughput 512 5 reliable    rtc-zig-chacha20-crc32c  233888.8 (229165.8-237001.1)          114.2 (111.9-115.7)                1.0 (1.0-1.0)                6.8 (6.8-6.9)   3
throughput 512 5 reliable    libdatachannel              26828.0 (25453.3-30199.4)             13.1 (12.4-14.7)                1.0 (1.0-1.0)           115.9 (87.4-120.7)   3
throughput 512 5 reliable    pion                       91853.1 (87834.0-135324.0)             44.9 (42.9-66.1)                1.0 (1.0-1.0)             44.7 (44.6-44.8)   3
throughput 1024 5 reliable   rtc-zig                  144461.8 (140797.6-148239.1)          141.1 (137.5-144.8)                1.0 (1.0-1.0)             10.9 (10.9-11.5)   3
throughput 1024 5 reliable   rtc-zig-crc32c           142173.6 (139288.8-149406.2)          138.8 (136.0-145.9)                1.0 (1.0-1.0)             11.1 (11.0-11.2)   3
throughput 1024 5 reliable   rtc-zig-chacha20-crc32c  118247.3 (116842.3-123699.9)          115.5 (114.1-120.8)                1.0 (1.0-1.0)             13.3 (13.3-13.4)   3
throughput 1024 5 reliable   libdatachannel              21482.2 (21227.7-22058.7)             21.0 (20.7-21.5)                1.0 (1.0-1.0)          140.4 (132.2-141.2)   3
throughput 1024 5 reliable   pion                        48555.9 (47159.4-68150.4)             47.4 (46.1-66.6)                1.0 (1.0-1.0)             83.9 (83.6-85.3)   3
throughput 1024 5 unreliable rtc-zig                  144903.1 (140787.7-150996.3)          141.5 (137.5-147.5)                1.0 (1.0-1.0)             11.0 (10.9-11.0)   3
throughput 1024 5 unreliable rtc-zig-crc32c           146120.5 (139281.3-148067.8)          142.7 (136.0-144.6)                1.0 (1.0-1.0)             11.1 (11.0-11.1)   3
throughput 1024 5 unreliable rtc-zig-chacha20-crc32c  120998.8 (116792.5-121259.3)          118.2 (114.1-118.4)                1.0 (1.0-1.0)             13.2 (13.2-13.4)   3
throughput 1024 5 unreliable libdatachannel              20890.3 (19528.6-23143.4)             20.4 (19.1-22.6)                1.0 (1.0-1.0)          141.3 (117.4-152.8)   3
throughput 1024 5 unreliable pion                        47286.6 (46256.9-48583.7)             46.2 (45.2-47.4)                1.0 (1.0-1.0)             83.8 (82.9-85.6)   3
throughput 8192 5 reliable   rtc-zig                     19888.5 (19527.1-19902.1)          155.4 (152.6-155.5)                1.0 (1.0-1.0)             80.3 (80.2-81.0)   3
throughput 8192 5 reliable   rtc-zig-crc32c              19419.9 (19201.2-20121.4)          151.7 (150.0-157.2)                1.0 (1.0-1.0)             81.2 (80.6-81.7)   3
throughput 8192 5 reliable   rtc-zig-chacha20-crc32c     16562.3 (16555.5-17229.9)          129.4 (129.3-134.6)                1.0 (1.0-1.0)             98.7 (98.5-98.8)   3
throughput 8192 5 reliable   libdatachannel                 3984.7 (3749.0-4023.0)             31.1 (29.3-31.4)                1.0 (1.0-1.0)          475.0 (473.1-702.3)   3
throughput 8192 5 reliable   pion                           5908.4 (5896.3-6023.3)             46.2 (46.1-47.1)                1.0 (1.0-1.0)          662.0 (653.2-673.4)   3
throughput 65536 5 reliable  rtc-zig                        2309.9 (2255.7-2350.8)          144.4 (141.0-146.9)                1.0 (1.0-1.0)          654.6 (651.0-661.4)   3
throughput 65536 5 reliable  rtc-zig-crc32c                 2328.8 (2293.5-2342.7)          145.5 (143.3-146.4)                1.0 (1.0-1.0)          659.5 (653.8-663.4)   3
throughput 65536 5 reliable  rtc-zig-chacha20-crc32c        1894.2 (1882.4-1905.9)          118.4 (117.6-119.1)                1.0 (1.0-1.0)          800.2 (795.7-800.7)   3
throughput 65536 5 reliable  libdatachannel                    475.3 (465.5-530.2)             29.7 (29.1-33.1)                1.0 (1.0-1.0)       5525.3 (3492.4-5539.8)   3
throughput 65536 5 reliable  pion                             854.2 (810.0-1197.1)             53.4 (50.6-74.8)                1.0 (1.0-1.0)       4696.4 (4588.4-4848.9)   3

connect
args                         implementation                               total_ms                       p50_ms                       p99_ms       rss_per_connection_kib        cpu_ms_per_connection   n
connect 1                    rtc-zig                                 3.3 (3.0-3.5)                2.1 (1.9-2.3)                2.1 (1.9-2.3)          498.0 (492.0-502.0)                2.2 (2.1-2.4)  10
connect 1                    rtc-zig-crc32c                          3.3 (3.2-3.5)                2.1 (2.0-2.3)                2.1 (2.0-2.3)          499.0 (492.0-504.0)                2.3 (2.2-2.4)  10
connect 1                    rtc-zig-chacha20-crc32c                 3.2 (3.0-3.6)                2.0 (1.9-2.3)                2.0 (1.9-2.3)          497.0 (490.0-500.0)                2.2 (2.0-2.4)  10
connect 1                    libdatachannel                       11.0 (10.2-63.5)               8.8 (8.2-61.3)               8.8 (8.2-61.3)       1842.0 (1792.0-1872.0)             17.2 (15.9-79.9)  10
connect 1                    pion                                    4.7 (4.0-5.0)                4.0 (3.2-4.3)                4.0 (3.2-4.3)       2382.0 (2236.0-2484.0)                7.8 (5.0-8.2)  10
connect 10                   rtc-zig                              11.0 (10.5-11.8)               9.4 (8.9-10.1)               9.6 (9.2-10.4)             85.2 (85.0-85.4)                1.2 (1.2-1.2)   3
connect 10                   rtc-zig-crc32c                        11.1 (9.9-11.9)               9.4 (9.3-10.2)               9.6 (9.5-10.5)             85.6 (84.6-85.8)                1.2 (1.2-1.2)   3
connect 10                   rtc-zig-chacha20-crc32c              11.7 (11.1-12.2)              10.0 (9.5-10.6)              10.2 (9.7-10.8)             84.6 (84.2-84.6)                1.2 (1.2-1.2)   3
connect 10                   libdatachannel                       76.2 (69.5-77.9)             13.8 (12.2-57.4)             61.1 (59.8-62.5)          425.8 (420.6-427.2)             21.5 (20.7-24.0)   3
connect 10                   pion                                 18.2 (18.0-72.9)             14.4 (14.2-68.9)             15.4 (15.2-70.4)          616.2 (605.0-618.8)                9.4 (8.7-9.6)   3
connect 50                   rtc-zig                              47.4 (43.7-51.2)             45.4 (42.0-48.4)             46.9 (43.3-49.7)             45.8 (45.6-45.9)                1.1 (1.1-1.1)   3
connect 50                   rtc-zig-crc32c                       46.3 (42.8-54.6)             44.4 (41.0-51.3)             46.0 (42.4-52.8)             45.6 (45.5-45.8)                1.1 (1.1-1.1)   3
connect 50                   rtc-zig-chacha20-crc32c              45.7 (42.6-52.9)             44.0 (40.9-49.5)             45.1 (42.2-51.2)             45.3 (45.3-45.4)                1.1 (1.1-1.1)   3
connect 50                   libdatachannel                    180.9 (173.6-181.6)             17.6 (16.0-18.0)             77.1 (76.0-85.5)          256.1 (255.5-256.2)             18.9 (18.5-18.9)   3
connect 50                   pion                                 65.7 (61.4-67.6)             14.5 (11.9-17.2)             30.1 (29.7-36.4)          323.5 (318.2-333.4)                6.5 (6.2-6.6)   3
connect 100                  rtc-zig                              80.7 (68.2-82.5)             77.2 (64.8-78.5)             79.9 (67.4-81.4)             40.4 (40.3-40.4)                1.1 (1.1-1.1)   3
connect 100                  rtc-zig-crc32c                       83.9 (81.3-86.5)             80.9 (78.0-83.5)             83.0 (80.3-86.0)             40.1 (39.8-40.4)                1.1 (1.1-1.1)   3
connect 100                  rtc-zig-chacha20-crc32c              88.3 (72.5-90.2)             84.1 (69.4-86.9)             87.9 (71.6-89.6)             39.8 (39.2-39.8)                1.1 (1.1-1.1)   3
connect 100                  libdatachannel                    308.7 (295.3-310.0)             25.8 (22.9-40.8)            91.8 (88.3-119.2)          234.5 (234.4-235.3)             18.3 (17.9-18.5)   3
connect 100                  pion                              112.9 (109.2-127.3)             44.9 (16.1-65.9)            95.7 (37.5-117.0)          263.8 (260.7-267.7)                5.8 (5.8-6.1)   3
connect 250                  rtc-zig                           182.1 (176.2-183.3)          172.3 (166.8-174.1)          179.1 (173.0-180.9)             36.9 (36.9-37.0)                1.1 (1.1-1.1)   3
connect 250                  rtc-zig-crc32c                    179.7 (178.9-181.1)          170.9 (170.8-172.4)          177.2 (176.1-178.4)             36.9 (36.9-37.0)                1.1 (1.1-1.1)   3
connect 250                  rtc-zig-chacha20-crc32c           179.6 (153.2-179.9)          171.2 (146.4-173.0)          177.0 (152.3-177.4)             36.7 (36.6-36.8)                1.1 (1.1-1.1)   3
connect 250                  libdatachannel                   684.7 (674.4-3319.5)             63.6 (57.2-64.4)            99.7 (98.9-102.7)          221.1 (220.7-221.4)             18.7 (18.1-19.7)   3
connect 250                  pion                              201.3 (194.4-208.8)             13.9 (10.6-51.0)            71.4 (59.5-100.8)          250.2 (247.1-251.9)                5.3 (5.2-5.4)   3
connect 500                  rtc-zig                           316.2 (314.4-326.8)          299.4 (298.1-309.3)          315.2 (313.6-324.5)             36.1 (36.1-36.2)                1.1 (1.1-1.1)   3
connect 500                  rtc-zig-crc32c                    325.9 (311.4-332.8)          306.8 (295.0-313.6)          323.2 (309.6-330.5)             36.1 (36.1-36.1)                1.1 (1.1-1.1)   3
connect 500                  rtc-zig-chacha20-crc32c           317.0 (292.3-317.1)          300.2 (275.9-300.7)          315.1 (290.9-316.2)             35.6 (35.6-35.6)                1.1 (1.1-1.1)   3
connect 500                  libdatachannel                 1167.9 (1161.9-1187.7)             65.0 (63.9-65.3)             95.3 (89.9-95.3)          216.0 (216.0-216.3)             18.3 (18.1-19.1)   3
connect 500                  pion                              350.2 (339.3-373.3)             21.2 (14.5-98.8)          198.5 (150.0-209.9)          233.5 (229.4-236.3)                5.7 (5.3-5.9)   3
connect 500 2                rtc-zig                           294.0 (289.2-298.1)          168.9 (149.6-181.1)          282.3 (280.9-290.5)             37.0 (37.0-37.0)                1.1 (1.1-1.2)   3
connect 500 2                rtc-zig-crc32c                    288.5 (285.3-292.3)          157.8 (157.0-177.0)          276.9 (274.9-278.7)             37.0 (36.9-37.0)                1.1 (1.1-1.1)   3
connect 500 4                rtc-zig                           294.9 (291.7-779.1)          123.5 (112.8-129.8)          283.8 (283.5-286.6)             38.1 (38.1-38.3)                1.3 (1.3-1.4)   3
connect 500 4                rtc-zig-crc32c                    300.3 (290.8-777.7)          110.7 (103.4-126.7)          285.9 (285.8-292.6)             38.2 (38.1-38.2)                1.3 (1.3-1.5)   3
connect 500 6                rtc-zig                           323.9 (313.5-778.8)            98.8 (97.4-104.6)          309.1 (307.4-317.1)             39.5 (39.4-39.5)                1.5 (1.5-1.6)   3
connect 500 6                rtc-zig-crc32c                    307.3 (304.3-776.3)            99.4 (93.6-100.0)          297.7 (297.1-308.8)             39.6 (39.6-39.6)                1.4 (1.4-1.6)   3

connect-serial
args                         implementation                                 p50_ms                       p99_ms                       max_ms   n
connect-serial 50            rtc-zig                                 1.7 (1.6-1.7)                1.9 (1.7-2.1)                2.2 (1.9-2.5)   3
connect-serial 50            rtc-zig-crc32c                          1.7 (1.6-1.7)                1.9 (1.9-1.9)                2.1 (2.0-2.2)   3
connect-serial 50            rtc-zig-chacha20-crc32c                 1.7 (1.6-1.7)                1.9 (1.8-1.9)                2.0 (1.9-2.0)   3
connect-serial 50            libdatachannel                          7.8 (7.7-8.0)             60.2 (58.8-60.7)             61.0 (61.0-61.2)   3
connect-serial 50            pion                                    3.3 (3.2-3.3)                4.5 (4.3-4.7)               4.9 (4.7-39.4)   3

hol
args                         implementation                                 p50_us                       p99_us                       max_us          sent_mib_per_second   n
hol 2000                     rtc-zig                        5096.6 (4745.8-5137.6)       6811.9 (6789.1-6851.5)       7055.5 (6893.7-7165.2)          154.5 (150.8-160.6)   3
hol 2000                     rtc-zig-crc32c                 5145.8 (5108.2-5176.1)       6852.9 (6818.4-6856.3)       8991.8 (7647.7-9019.9)          152.1 (151.2-153.7)   3
```

Shard rows: the benchmark creates all 500 pairs on its main thread before
the runtimes start, which takes most of `total_ms`; `p50_ms` shows the
latency the shards remove. The occasional 780 ms maximum is one connection
that waited out a 500 ms DTLS retransmission.

The `hol` rows are what the lack of I-DATA (RFC 8260) costs: a 64-byte ping
waits about 5 ms behind 256 KiB messages, against 0.1 ms on an idle
connection.

### Before and after

The original implementation (commit 1e1f1a7) and this one with `--crc32c`,
run alternately on the same host, three trials each, medians
(`results/benchmark-host-20261128-190036-ab.jsonl`):

| Workload | 1e1f1a7 | 5b2151e | Change |
| --- | ---: | ---: | ---: |
| Round trip, 64 B, p50 / p99 (µs) | 96.6 / 139.0 | 97.4 / 143.2 | none |
| Reliable 64 B (messages/s) | 599 k | 1283 k | +114% |
| Reliable 1 KiB (messages/s) | 112 k | 147 k | +31% |
| Reliable 8 KiB (MiB/s) | 117 | 156 | +33% |
| Reliable 64 KiB (MiB/s) | 117 | 139 | +19% |
| CPU per 1 KiB message (µs) | 12.8 | 11.1 | -13% |
| 100 concurrent connections (ms) | 272 | 77 | -72% |
| 500 concurrent connections (ms) | 1240 | 325 | -74% |
| CPU per connection (ms) | 3.5 | 1.1 | -69% |
| Memory per peer at 500 (KiB) | 39.9 | 36.1 | -10% |

### Soak

`soak 7000 50` at commit 2299811 (before zero checksums and the last
review fixes): 6960 s, 6955 connections replaced, 16.9 million reliable
messages with none lost, reordered, or corrupted, no connection failures;
RSS 10.5 to 10.8 MiB and live Zig allocations 4.8 to 5.1 MiB over the run,
flat after the first 30 minutes as the bounded transaction table fills
(`results/benchmark-host-20261128-192437-soak.jsonl`).

`soak 3600 50` at commit 5b2151e: 3597 connections replaced, 8.8 million
reliable messages with none lost, reordered, or corrupted, no failures; RSS
10.7 to 10.9 MiB, flat after 40 minutes, live Zig allocations flat at 2.5 MiB
after 30 (`results/benchmark-host-20261129-soak-3600.jsonl`). An earlier
`soak 1800 50` on the same commit saw RSS step from 9.2 to 17.9 MiB in its
last five minutes while live Zig and libc allocations stayed flat
(`results/benchmark-host-20261128-190036-soak.jsonl`); the cause was not found and
the longer run did not repeat it.
