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
1.27.4; host load average about 1. Median of trials with min-max in
parentheses. Data-path rows are from `results/benchmark-host-20261128-190036.jsonl`
(commit 5b2151e); connection, shard, and head-of-line rows from
`results/benchmark-host-20261128-221255.jsonl` (commit 6536d32, which only changes
how the benchmark sets connections up).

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
connect 1                    rtc-zig                                 3.5 (3.4-3.5)                2.3 (2.1-2.7)                2.3 (2.1-2.7)          302.0 (302.0-304.0)                2.8 (2.6-3.4)  10
connect 1                    rtc-zig-crc32c                          3.5 (3.4-3.6)                2.2 (2.1-2.7)                2.2 (2.1-2.7)          302.0 (302.0-304.0)                2.8 (2.6-3.3)  10
connect 1                    rtc-zig-chacha20-crc32c                 3.5 (3.4-3.7)                2.2 (2.1-2.5)                2.2 (2.1-2.5)          302.0 (302.0-304.0)                2.8 (2.7-3.1)  10
connect 1                    libdatachannel                       11.8 (11.2-60.2)               9.8 (9.2-58.2)               9.8 (9.2-58.2)       1839.0 (1818.0-1882.0)             19.2 (18.0-86.2)  10
connect 1                    pion                                    5.4 (4.8-5.6)                4.6 (4.1-4.8)                4.6 (4.1-4.8)       2399.0 (2312.0-2514.0)                9.0 (8.0-9.8)  10
connect 10                   rtc-zig                              13.3 (11.2-14.4)             11.9 (10.4-12.7)             12.1 (10.6-12.9)             66.2 (65.8-66.4)                1.6 (1.4-1.6)   3
connect 10                   rtc-zig-crc32c                       12.1 (11.1-14.4)             10.5 (10.1-12.7)             10.8 (10.3-12.9)             66.0 (65.6-66.6)                1.5 (1.5-1.7)   3
connect 10                   rtc-zig-chacha20-crc32c              12.3 (12.2-13.3)             11.3 (11.1-11.8)             11.6 (11.3-12.0)             65.6 (65.2-65.6)                1.5 (1.5-1.6)   3
connect 10                   libdatachannel                       80.3 (79.1-82.5)             15.5 (14.4-18.7)             61.8 (61.2-65.2)          421.6 (418.2-424.8)             26.4 (23.9-28.2)   3
connect 10                   pion                                 21.6 (20.8-22.3)             17.1 (16.6-17.3)             19.7 (18.2-20.5)          605.2 (596.2-622.0)             10.9 (10.8-11.3)   3
connect 50                   rtc-zig                              53.7 (52.4-54.7)             50.7 (49.8-52.0)             52.3 (51.2-53.2)             41.2 (41.1-41.4)                1.4 (1.4-1.4)   3
connect 50                   rtc-zig-crc32c                       55.9 (55.9-58.0)             53.0 (52.8-55.1)             54.5 (53.9-56.8)             41.2 (41.1-41.2)                1.5 (1.4-1.5)   3
connect 50                   rtc-zig-chacha20-crc32c              54.7 (54.7-57.3)             52.1 (52.1-54.5)             53.8 (53.5-56.2)             40.6 (40.6-40.9)                1.4 (1.3-1.5)   3
connect 50                   libdatachannel                    196.3 (190.3-211.4)             22.4 (19.7-36.3)             80.0 (79.2-83.5)          256.5 (255.7-256.6)             21.8 (19.5-21.8)   3
connect 50                   pion                                 60.9 (58.3-76.4)             17.3 (16.6-17.4)             29.4 (26.6-40.9)          317.0 (314.6-325.7)                7.5 (7.2-7.5)   3
connect 100                  rtc-zig                           123.9 (123.0-139.9)          118.5 (117.5-134.0)          121.2 (121.1-137.6)             37.7 (37.5-37.9)                1.5 (1.5-1.5)   3
connect 100                  rtc-zig-crc32c                    125.7 (113.8-132.2)          120.6 (109.3-126.9)          123.7 (112.4-130.3)             37.7 (37.6-37.9)                1.4 (1.4-1.5)   3
connect 100                  rtc-zig-chacha20-crc32c           123.4 (113.8-140.0)          118.2 (108.4-135.9)          121.2 (111.7-138.9)             37.4 (37.2-37.4)                1.4 (1.4-1.6)   3
connect 100                  libdatachannel                    364.3 (329.2-382.3)             29.2 (26.1-63.1)           104.8 (87.1-113.9)          234.5 (234.0-234.8)             22.7 (21.2-24.6)   3
connect 100                  pion                              123.6 (107.0-125.6)              21.8 (8.6-66.3)            73.2 (59.3-117.5)          278.5 (278.1-283.3)                7.0 (6.9-7.5)   3
connect 250                  rtc-zig                           293.1 (287.7-301.1)          236.2 (225.1-237.9)          290.3 (284.6-297.5)             35.8 (35.8-35.8)                1.4 (1.4-1.5)   3
connect 250                  rtc-zig-crc32c                    286.9 (286.9-291.5)          232.5 (222.7-239.3)          283.8 (283.2-289.4)             35.8 (35.8-35.9)                1.4 (1.4-1.5)   3
connect 250                  rtc-zig-chacha20-crc32c           281.7 (278.4-293.5)          238.6 (234.1-238.7)          278.3 (275.4-290.8)             35.4 (35.4-35.5)                1.5 (1.5-1.5)   3
connect 250                  libdatachannel                    781.4 (755.4-799.0)             69.5 (69.4-71.6)           104.5 (92.7-108.0)          221.0 (220.8-221.4)             22.4 (22.1-23.2)   3
connect 250                  pion                              246.8 (233.9-276.5)               9.5 (7.7-13.9)            75.3 (38.8-169.7)          242.6 (242.5-250.2)                6.8 (6.5-7.3)   3
connect 500                  rtc-zig                           479.1 (477.7-482.0)          388.1 (385.4-391.2)          475.4 (473.3-477.5)             35.4 (35.3-35.6)                1.4 (1.4-1.4)   3
connect 500                  rtc-zig-crc32c                    469.4 (455.8-477.0)          388.3 (381.7-403.9)          466.0 (451.8-473.3)             35.4 (35.3-35.4)                1.4 (1.4-1.5)   3
connect 500                  rtc-zig-chacha20-crc32c           483.7 (477.0-496.8)          395.1 (387.2-406.1)          479.8 (473.6-493.3)             34.9 (34.9-34.9)                1.5 (1.4-1.5)   3
connect 500                  libdatachannel                 1487.2 (1470.6-1556.0)             70.2 (49.0-72.6)           104.3 (99.3-109.6)          216.1 (216.0-216.2)             23.2 (22.2-23.4)   3
connect 500                  pion                              418.7 (405.0-434.4)              20.0 (7.4-52.4)           271.5 (47.3-343.8)          234.1 (232.5-243.4)                7.1 (6.6-7.5)   3
connect 500 2                rtc-zig                           328.3 (319.5-362.6)          258.1 (252.3-264.2)          325.1 (315.9-360.6)             35.7 (35.6-35.9)                1.6 (1.6-1.6)   3
connect 500 2                rtc-zig-crc32c                    363.0 (327.4-368.8)          267.1 (262.8-285.0)          337.9 (323.4-359.9)             35.7 (35.6-36.0)                1.6 (1.6-1.6)   3
connect 500 4                rtc-zig                           427.7 (401.6-844.1)          171.5 (169.0-184.2)          370.1 (334.8-379.7)             36.5 (36.4-36.6)                1.8 (1.8-1.9)   3
connect 500 4                rtc-zig-crc32c                    382.4 (372.4-397.6)          182.5 (176.2-184.4)          318.9 (258.7-381.2)             36.6 (36.4-36.6)                1.8 (1.8-1.8)   3
connect 500 6                rtc-zig                           369.5 (348.7-392.3)          155.9 (148.6-166.8)          295.0 (293.1-332.2)             37.4 (37.4-37.4)                2.1 (2.0-2.2)   3
connect 500 6                rtc-zig-crc32c                    387.0 (362.1-387.6)          151.9 (150.6-151.9)          318.2 (287.1-326.0)             37.4 (37.4-37.5)                2.1 (2.0-2.1)   3

connect-serial
args                         implementation                                 p50_ms                       p99_ms                       max_ms   n
connect-serial 50            rtc-zig                                 1.7 (1.7-1.8)                1.9 (1.9-2.0)                2.1 (2.1-2.2)   3
connect-serial 50            rtc-zig-crc32c                          1.7 (1.7-1.7)                2.0 (1.9-2.1)                2.1 (2.0-2.2)   3
connect-serial 50            rtc-zig-chacha20-crc32c                 1.7 (1.7-1.7)                1.9 (1.9-2.1)                2.0 (2.0-2.2)   3
connect-serial 50            libdatachannel                          8.6 (8.5-8.9)             58.6 (57.4-59.5)             59.1 (57.6-59.6)   3
connect-serial 50            pion                                    3.6 (3.6-3.6)                4.7 (4.5-4.7)                4.9 (4.7-5.0)   3

hol
args                         implementation                                 p50_us                       p99_us                       max_us          sent_mib_per_second   n
hol 2000                     rtc-zig                        5606.8 (4410.9-5630.7)       7639.2 (6552.4-7644.9)       8394.8 (7339.6-8674.0)          135.7 (135.5-139.5)   3
hol 2000                     rtc-zig-crc32c                 5656.2 (5613.8-5721.2)       7449.8 (7088.8-7749.4)       7790.0 (7593.8-7966.3)          134.6 (133.3-135.4)   3
```

Connection rows: all `n` pairs are set up at once, on the runtimes' own
threads while they poll, and each latency runs from that pair's offer to
both channels being open, so p50 includes the wait behind the pairs set up
before it. Pion's and libdatachannel's harnesses time each connection from
its own start in a goroutine or thread, so compare `total_ms` across
implementations, not `p50_ms`.

Shard rows: both sides of every pair run in this one process on 12 hardware
threads, so the offering side's handshakes compete with the answering
shards. They lower the median latency more than the total.

The `hol` rows are what the lack of I-DATA (RFC 8260) costs: a 64-byte ping
waits about 5.6 ms behind 256 KiB messages, against 0.1 ms on an idle
connection.

### Before and after

The original implementation (commit 1e1f1a7) and this one with `--crc32c`,
run alternately on the same host, three trials each, medians
(`results/benchmark-host-20261128-190036-ab.jsonl`). Both used the earlier
connection harness, which set every pair up on the main thread first:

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
