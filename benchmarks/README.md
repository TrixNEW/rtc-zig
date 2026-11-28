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
| `churn <cycles>` | Connect and destroy one pair repeatedly in one process, sampling RSS, live Zig allocator bytes, and live libc bytes |

A connection counts as established when the answering side has opened both
`ReliableDataChannel` and `UnreliableDataChannel` and the offering side sees
both open.

## Fairness

- All three use DTLS 1.2 with ECDHE-ECDSA P-256 certificates, SCTP over DTLS,
  and in-band DCEP channels with the same reliability settings.
- Cipher suites differ by default. rtc-zig and Pion negotiate
  AES-128-GCM. Unpatched libdatachannel keeps Mbed TLS's default order and
  negotiates ChaCha20-Poly1305. The `rtc-zig-chacha20` rows force
  ChaCha20-Poly1305 in rtc-zig for an equal-crypto comparison.
- Threading differs by design. rtc-zig runs one runtime per side, each on its
  own thread (two threads). libdatachannel uses its thread pool and one
  socket per connection. Pion runs goroutines with one socket per connection.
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

WSL2 (Linux 6.6.87.2), AMD Ryzen 5 5500, 12 threads; Zig 0.17.0, Go 1.27.4.
Median of trials, with min-max in parentheses. Data-path rows come from
`results/benchmark-host-20261127-201236.jsonl` (commit d74236a); connection rows from
`results/benchmark-host-20261127-204736.jsonl` (commit 7fe63c1), after the connection
setup fixes. Between the two commits the data path changed only in the Linux
`sendmmsg` loop, which retries a datagram once on `EPERM` and does nothing
otherwise.

```text
rtt
args                         implementation                          p50_us                       p99_us                      p999_us        cpu_us_per_round_trip   n
rtt 10000                    rtc-zig                      97.5 (96.5-104.4)          141.9 (140.2-143.9)          176.0 (171.9-177.4)             97.6 (97.4-98.6)   3
rtt 10000                    rtc-zig-chacha20             97.2 (97.2-104.6)          142.5 (140.6-153.9)          177.9 (177.4-189.6)            98.8 (98.2-102.6)   3
rtt 10000                    libdatachannel             328.3 (327.5-339.2)          412.7 (410.0-440.0)          457.7 (451.4-494.0)          491.2 (489.5-492.0)   3
rtt 10000                    pion                       155.1 (149.3-171.2)          318.3 (306.0-363.6)          592.7 (581.5-723.2)          277.3 (261.9-283.8)   3

throughput
args                         implementation             messages_per_second               mib_per_second                delivery_rate           cpu_us_per_message   n
throughput 64 5 reliable     rtc-zig           585174.4 (576744.1-592121.0)             35.7 (35.2-36.1)                1.0 (1.0-1.0)                2.1 (2.1-2.1)   3
throughput 64 5 reliable     rtc-zig-chacha20  595466.2 (594952.4-613219.4)             36.3 (36.3-37.4)                1.0 (1.0-1.0)                2.1 (2.1-2.1)   3
throughput 64 5 reliable     libdatachannel       33217.4 (31918.2-33616.3)                2.0 (1.9-2.1)                1.0 (1.0-1.0)          102.5 (101.7-106.0)   3
throughput 64 5 reliable     pion              346250.2 (339109.8-377528.1)             21.1 (20.7-23.0)                1.0 (1.0-1.0)             10.1 (10.1-10.4)   3
throughput 64 5 unreliable   rtc-zig           597035.7 (591392.8-597985.0)             36.4 (36.1-36.5)                1.0 (1.0-1.0)                2.1 (2.0-2.1)   3
throughput 64 5 unreliable   rtc-zig-chacha20  597917.8 (590935.8-601665.3)             36.5 (36.1-36.7)                1.0 (1.0-1.0)                2.1 (2.1-2.1)   3
throughput 64 5 unreliable   libdatachannel       23606.1 (22966.5-29768.6)                1.4 (1.4-1.8)                1.0 (1.0-1.0)          115.6 (113.7-142.4)   3
throughput 64 5 unreliable   pion              479518.6 (477131.7-485463.2)             29.3 (29.1-29.6)                1.0 (1.0-1.0)                9.4 (9.4-9.4)   3
throughput 256 5 reliable    rtc-zig           294186.9 (293358.4-299769.9)             71.8 (71.6-73.2)                1.0 (1.0-1.0)                4.5 (4.5-4.8)   3
throughput 256 5 reliable    rtc-zig-chacha20  291446.9 (290632.1-292454.2)             71.2 (71.0-71.4)                1.0 (1.0-1.0)                4.9 (4.8-4.9)   3
throughput 256 5 reliable    libdatachannel      67648.8 (34170.0-103881.0)              16.5 (8.3-25.4)                1.0 (1.0-1.0)             35.0 (21.7-95.1)   3
throughput 256 5 reliable    pion              171371.6 (170534.8-180003.4)             41.8 (41.6-43.9)                1.0 (1.0-1.0)             25.3 (24.7-25.4)   3
throughput 256 5 unreliable  rtc-zig           302165.0 (299722.1-302363.9)             73.8 (73.2-73.8)                1.0 (1.0-1.0)                4.5 (4.5-4.6)   3
throughput 256 5 unreliable  rtc-zig-chacha20  337679.3 (318722.7-342936.7)             82.4 (77.8-83.7)                1.0 (1.0-1.0)                4.3 (4.3-4.5)   3
throughput 256 5 unreliable  libdatachannel       35806.0 (34980.9-36069.8)                8.7 (8.5-8.8)                1.0 (1.0-1.0)             93.4 (92.3-95.8)   3
throughput 256 5 unreliable  pion              173236.2 (171013.0-173741.6)             42.3 (41.8-42.4)                1.0 (1.0-1.0)             24.8 (24.7-25.1)   3
throughput 512 5 reliable    rtc-zig           182873.2 (182409.7-206375.7)            89.3 (89.1-100.8)                1.0 (1.0-1.0)                7.9 (7.7-7.9)   3
throughput 512 5 reliable    rtc-zig-chacha20  183500.3 (176019.3-184262.4)             89.6 (85.9-90.0)                1.0 (1.0-1.0)                8.1 (8.1-8.3)   3
throughput 512 5 reliable    libdatachannel       29757.3 (27935.3-52397.0)             14.5 (13.6-25.6)                1.0 (1.0-1.0)           109.3 (43.8-116.0)   3
throughput 512 5 reliable    pion                 93809.5 (89030.0-93920.7)             45.8 (43.5-45.9)                1.0 (1.0-1.0)             45.5 (45.4-47.9)   3
throughput 1024 5 reliable   rtc-zig           106918.4 (106338.6-107598.6)          104.4 (103.8-105.1)                1.0 (1.0-1.0)             14.1 (14.1-14.2)   3
throughput 1024 5 reliable   rtc-zig-chacha20  105626.2 (104878.4-105735.5)          103.2 (102.4-103.3)                1.0 (1.0-1.0)             14.7 (14.6-14.8)   3
throughput 1024 5 reliable   libdatachannel       23684.6 (22034.5-42745.1)             23.1 (21.5-41.7)                1.0 (1.0-1.0)           127.2 (53.3-144.6)   3
throughput 1024 5 reliable   pion                 49148.3 (47594.4-49436.3)             48.0 (46.5-48.3)                1.0 (1.0-1.0)             87.3 (86.7-89.4)   3
throughput 1024 5 unreliable rtc-zig           109537.5 (109044.9-110442.4)          107.0 (106.5-107.9)                1.0 (1.0-1.0)             13.8 (13.8-13.9)   3
throughput 1024 5 unreliable rtc-zig-chacha20  107293.9 (105306.0-107518.6)          104.8 (102.8-105.0)                1.0 (1.0-1.0)             14.5 (14.5-14.7)   3
throughput 1024 5 unreliable libdatachannel       37280.7 (35503.8-42625.7)             36.4 (34.7-41.6)                1.0 (1.0-1.0)             56.7 (52.9-60.1)   3
throughput 1024 5 unreliable pion                 50497.4 (48909.4-54705.1)             49.3 (47.8-53.4)                1.0 (1.0-1.0)             86.9 (84.8-87.4)   3
throughput 8192 5 reliable   rtc-zig              14544.1 (13769.3-14675.1)          113.6 (107.6-114.7)                1.0 (1.0-1.0)          105.0 (103.3-110.1)   3
throughput 8192 5 reliable   rtc-zig-chacha20     14336.8 (14257.3-14346.7)          112.0 (111.4-112.1)                1.0 (1.0-1.0)          109.2 (109.1-109.8)   3
throughput 8192 5 reliable   libdatachannel          5486.5 (3879.2-5551.5)             42.9 (30.3-43.4)                1.0 (1.0-1.0)          385.1 (381.7-728.9)   3
throughput 8192 5 reliable   pion                    6107.1 (5753.7-6140.6)             47.7 (45.0-48.0)                1.0 (1.0-1.0)          687.0 (684.0-728.0)   3
throughput 65536 5 reliable  rtc-zig                 1695.4 (1670.2-1730.4)          106.0 (104.4-108.2)                1.0 (1.0-1.0)          874.5 (872.7-878.9)   3
throughput 65536 5 reliable  rtc-zig-chacha20        1666.7 (1658.0-1752.7)          104.2 (103.6-109.5)                1.0 (1.0-1.0)          916.1 (913.4-919.5)   3
throughput 65536 5 reliable  libdatachannel             532.2 (526.7-810.4)             33.3 (32.9-50.7)                1.0 (1.0-1.0)       5192.7 (2586.2-5367.9)   3
throughput 65536 5 reliable  pion                       858.0 (845.8-876.1)             53.6 (52.9-54.8)                1.0 (1.0-1.0)       4832.7 (4711.8-5001.1)   3

connect
args                         implementation                        total_ms                       p50_ms                       p99_ms       rss_per_connection_kib        cpu_ms_per_connection   n
connect 1                    rtc-zig                          5.8 (5.7-6.3)                4.6 (4.4-5.0)                4.6 (4.4-5.0)          448.0 (448.0-448.0)                4.9 (4.7-5.4)  10
connect 1                    rtc-zig-chacha20                 5.7 (5.5-5.9)                4.5 (4.3-4.7)                4.5 (4.3-4.7)          448.0 (448.0-576.0)                4.7 (4.6-5.0)  10
connect 1                    libdatachannel                12.3 (10.0-60.8)               9.6 (7.9-59.0)               9.6 (7.9-59.0)       1504.0 (1408.0-1536.0)             18.1 (16.1-91.0)  10
connect 1                    pion                             5.2 (4.8-5.9)                4.5 (4.1-5.1)                4.5 (4.1-5.1)       2240.0 (2112.0-2368.0)                8.6 (8.2-9.1)  10
connect 10                   rtc-zig                       30.7 (29.2-32.2)             28.9 (28.0-31.4)             29.1 (28.5-31.7)             83.2 (83.2-83.2)                3.6 (3.6-3.7)   3
connect 10                   rtc-zig-chacha20              32.5 (31.2-33.9)             31.7 (30.4-32.1)             32.0 (30.7-32.4)             83.2 (83.2-83.2)                3.5 (3.5-3.5)   3
connect 10                   libdatachannel                73.1 (67.5-74.7)             13.1 (12.3-14.3)             59.4 (58.4-61.5)          377.6 (377.6-377.6)             22.5 (20.7-26.1)   3
connect 10                   pion                          18.6 (18.1-18.8)             14.5 (12.8-15.1)             16.2 (14.5-16.8)          582.4 (569.6-608.0)               9.6 (9.4-10.0)   3
connect 50                   rtc-zig                    155.5 (151.1-163.8)          152.5 (148.2-160.8)          154.3 (150.0-162.7)             46.1 (46.1-47.4)                3.4 (3.4-3.5)   3
connect 50                   rtc-zig-chacha20           153.0 (142.7-157.3)          150.5 (140.3-154.5)          151.8 (141.5-156.0)             46.1 (46.1-46.1)                3.4 (3.4-3.4)   3
connect 50                   libdatachannel             194.8 (185.6-208.9)             58.1 (17.9-64.6)           103.8 (85.0-104.4)          245.8 (245.8-248.3)             20.9 (19.5-24.9)   3
connect 50                   pion                         90.5 (79.1-255.8)             49.8 (17.8-67.7)             67.7 (40.0-86.0)          303.4 (289.3-304.6)                7.3 (7.1-7.3)   3
connect 100                  rtc-zig                    259.5 (223.4-262.1)          254.8 (218.0-257.4)          258.6 (222.3-261.3)             42.2 (41.6-42.2)                3.4 (3.4-3.5)   3
connect 100                  rtc-zig-chacha20           259.5 (257.6-278.3)          254.6 (253.3-273.8)          258.6 (256.8-276.7)             41.6 (41.6-41.6)                3.4 (3.4-3.4)   3
connect 100                  libdatachannel             311.6 (293.3-330.4)             56.8 (21.3-61.6)           109.8 (99.5-141.5)          229.8 (229.1-229.8)             19.5 (18.4-19.5)   3
connect 100                  pion                       134.0 (133.5-140.3)              18.2 (9.6-53.0)            76.3 (63.3-114.5)          266.2 (264.3-275.2)                5.9 (5.8-6.0)   3
connect 250                  rtc-zig                  1008.5 (964.4-1045.7)          595.6 (547.1-607.1)          938.4 (887.1-960.0)             39.2 (38.9-39.4)                3.6 (3.6-3.7)   3
connect 250                  rtc-zig-chacha20          988.8 (986.0-1047.3)          604.6 (549.1-613.9)          963.4 (911.4-978.4)             38.4 (38.1-38.4)                3.6 (3.6-3.6)   3
connect 250                  libdatachannel             665.5 (576.3-675.6)             64.7 (33.3-65.0)          105.8 (104.3-109.6)          218.9 (218.4-219.6)             19.0 (18.8-19.4)   3
connect 250                  pion                       236.3 (212.8-266.4)             18.8 (6.6-101.9)            72.9 (43.4-146.1)          243.5 (235.3-251.1)                5.5 (5.5-5.6)   3
connect 500                  rtc-zig                 2160.4 (2138.1-2167.2)       1229.2 (1176.0-1238.8)       2140.4 (2135.3-2157.6)             38.9 (38.7-39.2)                3.9 (3.8-3.9)   3
connect 500                  rtc-zig-chacha20        2120.5 (2078.3-2275.6)       1197.1 (1020.9-1302.2)       1849.5 (1714.6-2052.7)             38.0 (37.8-38.4)                3.9 (3.8-4.0)   3
connect 500                  libdatachannel          1248.8 (1195.6-1307.1)             68.3 (68.1-68.4)          114.4 (112.8-117.0)          215.3 (215.2-215.3)             19.5 (18.8-19.8)   3
connect 500                  pion                       399.6 (390.9-433.7)               4.7 (4.4-33.5)          144.2 (136.7-194.2)          240.5 (231.2-240.6)                5.2 (5.2-5.3)   3

connect-serial
args                         implementation                          p50_ms                       p99_ms                       max_ms   n
connect-serial 50            rtc-zig                          4.0 (4.0-4.0)                4.3 (4.3-4.5)                4.6 (4.5-4.6)   3
connect-serial 50            rtc-zig-chacha20                 4.0 (4.0-4.0)                4.4 (4.3-4.5)                4.5 (4.3-4.5)   3
connect-serial 50            libdatachannel                   7.4 (7.4-7.5)             57.8 (57.6-59.2)             57.9 (57.9-59.6)   3
connect-serial 50            pion                             3.2 (3.2-3.4)                4.8 (4.2-4.9)              5.0 (4.4-205.3)   3
```

Burst connection setup is bound by handshake crypto on one runtime thread per
side (about 2 ms of ECDHE and ECDSA each); libdatachannel and Pion spread it
over cores. Run one runtime per core to scale setup rate.

Churn, rtc-zig only, `churn 3000` on the same host: RSS 2.8 MiB after the first
375 cycles and 2.9 MiB after 3000; live libc memory (Mbed TLS) stays at 41 KiB;
live Zig allocations go from 112 KiB to 172 KiB as the runtime's bounded
transaction table (16 384 entries) fills.
