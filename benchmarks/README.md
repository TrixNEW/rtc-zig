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
