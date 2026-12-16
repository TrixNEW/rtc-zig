# Production readiness

The state of rtc-zig as a replacement for libdatachannel under nethernet-zig
(Bifrost, Quark v6). This covers the audit and hardening pass that began at
commit a3fd092.

## Integration update

The current interop driver drops a fragment of a large unreliable message
and checks that the next message gets through. The earlier results below
describe the original audit. Mbed TLS payload allocations now have a
512 KiB session cap and a configurable 1 GiB process cap. Allocator
overhead and application or SCTP buffers are separate. Candidates with
a mismatched ICE ufrag are ignored. An untagged remote candidate still
needs generation isolation by the signaling layer.

## Classification

**Not ready for production with Minecraft Bedrock.** The protocol stack
interoperates with Pion and Chromium, passes its test, fuzz and simulation
suites, and has no known open defects above medium severity. Production use
is still blocked by checks that were not run:

1. **Vanilla Bedrock clients (release blocker).** No vanilla client has
   connected through rtc-zig. Chromium (libwebrtc) is the closest proxy and
   passes, but neither Bedrock's own configuration nor NetherNet signaling has
   been exercised.
2. **NetherNet deployment.** The [adapter](nethernet.md) now uses rtc-zig.
   Production signaling, relay credentials and real gameplay still need validation.
3. **Hosted CI.** `.github/workflows/ci.yml` has never run on a hosted runner.
4. **Platforms.** Tested on Windows 11 and Linux (WSL2) on x86_64 only. macOS,
   ARM64, and multi-core Windows servers are untested.
5. **Long soaks.** The longest soak is 60 minutes. The 8-hour and 24-hour
   runs below have not been done.
6. **Cross-machine runs.** Every network test used loopback or the in-process
   simulator.

## Changes in this pass

| Commit | Area | Change |
| --- | --- | --- |
| a431f02 | DCEP | OPEN and ACK bypass the send-buffer limit, so a channel opens even while the buffer is full |
| 36b0199 | SCTP, Connection | Per-channel fair-share admission: one stream may hold at most three quarters of `send_buffer`, so a reliable backlog never blocks the unreliable channel. `Connection` admits each channel against the same rule, so no message waits in its ring behind another channel's. |
| 85d5c09 | ICE | The controlled side follows a remote whose NAT rebinds, once the old path has been quiet for 2.5 s. Consent checks from the controlling side carry USE-CANDIDATE. |
| eb7d425 | DTLS | ECDHE secrets and ECDSA temporaries are wiped |
| 267ff26 | DTLS | RSA peer keys over 4096 bits, or with exponents over 32 bits, are refused before any signature check. Local keys must be EC. |
| 0348364 | SCTP | Replayed COOKIE ECHOs are ignored after setup. A FORWARD-TSN that completes a deferred reset finishes it. Unread reset events are bounded. |
| c2423d8 | SCTP | Abandoning many partially reliable messages is linear, not quadratic |
| c0130ed | SCTP | An abandoned, partly sent message gets one placeholder TSN, so the receiver always learns to drop its partial message. Before, the receiver could hold that partial message forever. |
| b1d8869, e3fffba | SCTP | A SACK that no longer reports a gap counts one miss instead of retransmitting at once (RFC 9260 section 6.2.1). SHUTDOWN's cumulative TSN no longer counts as reneging. |
| 4bfd8aa | SCTP | Both requests in one RE-CONFIG chunk are answered, the last two answers are kept for retransmissions, and an out-of-sequence request cannot overwrite them |
| b3fd077 | SCTP | FORWARD-TSN is accepted in SHUTDOWN-SENT, as DATA is |
| 18110e1 | DCEP | An OPEN that cannot become a channel resets its stream instead of being ignored |
| e9de0f2 | SCTP | A failed allocation no longer drops pending stream resets |
| 4f763f5 | SCTP | A peer that flips a gap on and off can no longer overflow a chunk's miss count, which panicked in safe builds |
| e114188 | DTLS | x86_64 builds for a CPU without AES-NI, PCLMULQDQ, or AVX pick Zig's or Mbed TLS's AES-GCM at run time (see [CPU support](#cpu-support)) |
| 7c40cbb | TURN, ICE | 438 Stale Nonce retries are bounded, long realms and nonces fit the request buffer, and one relay's errors no longer stop the ICE checks and consent of the whole agent |

The regression tests for c0130ed, b1d8869, 4bfd8aa, b3fd077, 18110e1,
4f763f5, and the TURN part of 7c40cbb were run against the code before the
fix and fail there, as did those for a431f02 and 36b0199. The tests for
85d5c09, 267ff26, 0348364, and c2423d8 were not re-run against the old code.
e3fffba (one miss per SACK, which 4f763f5's test exercises), the
memory wipes (eb7d425), the allocation-failure path (e9de0f2), and the ICE
part of 7c40cbb have no test of their own.

## Open issues

| Area | Issue | Severity | Notes |
| --- | --- | --- | --- |
| ICE-lite | A peer-reflexive request can move the path once after a restart | Medium, only with `ice.lite` | NetherNet does not use lite. Already documented in [protocol.md](protocol.md). |
| DTLS, ICE-lite | Without HelloVerifyRequest the server role can reflect handshakes to unverified addresses | Medium, only with `ice.lite` | Full ICE verifies the address before DTLS |
| ICE | The transaction table is flushed globally rather than per pair | Low | |
| DTLS | Generic aarch64 builds use Mbed TLS's AES-GCM, which costs 9-14% of bulk throughput on x86_64 and was not measured on aarch64. Outside Linux, Mbed TLS assumes the crypto extensions are present. | Low | See [CPU support](#cpu-support) |
| SCTP | A reset of all streams (no stream list) emits no events | Low | WebRTC only resets named streams |
| DCEP | Lifetimes over 65 535 ms are clamped | Low | `channel.Options.max_lifetime_ms` is `u16` |

## Verification

| Check | Result |
| --- | --- |
| `zig build test`, Windows 11, Debug and `-Dcpu=baseline` | Passing, including every new regression test |
| `zig build test`, Linux (WSL2), Debug, ReleaseSafe, ReleaseFast (`-Dfuzz-iterations=20000`), and baseline ReleaseSafe | Passing |
| ThreadSanitizer (`-Dsanitize-thread=true`, Mbed TLS included) | Passing |
| `zig build fuzz -Doptimize=ReleaseSafe --fuzz=2M` (STUN, SDP, SCTP with and without I-DATA) | 8.0 million inputs in 346 s, 7.3% coverage of instrumented edges, no failures |
| Baseline binaries under `qemu-x86_64 -cpu qemu64` and `-cpu Westmere` | Tests and an AES-GCM transfer pass |
| Cross-compilation for x86_64 and aarch64 Linux, macOS, and Windows | Builds |
| `zig build interop`, Pion webrtc v4.2.26 | 4/4: both roles, with and without interleaving |
| `zig build interop`, Chromium (`peer.mjs`) | 4/4 without the interleaving field trial, 4/4 with it |
| libdatachannel interop | Not re-run in this pass |
| Abandoning a message partway through sending (placeholder TSN in FORWARD-TSN) | rtc-zig with itself only. Interop sends single-chunk unreliable messages, so dcsctp (libwebrtc, Bedrock) never saw it. |
| AddressSanitizer | Not available in Zig 0.17. Valgrind runs from earlier passes are in [protocol.md](protocol.md). |

## CPU support

Measured on a Ryzen 5 5500 (WSL2, ReleaseFast, `throughput <size> 5
reliable`, medians of 3). The same commit was built three ways:

| Build | 1 KiB (MiB/s) | 64 KiB (MiB/s) | 256 KiB (MiB/s) |
| --- | ---: | ---: | ---: |
| Native CPU (Zig AES-GCM) | 161 | 164 | 164 |
| `-Dcpu=native-aes-pclmul` (Mbed TLS AES-GCM, AES-NI detected at run time) | 147 | 141 | 144 |
| `-Dcpu=baseline`, before run-time dispatch | 131 | 134 | 133 |
| `-Dcpu=baseline` with run-time dispatch (separate run; native measured 151, 152, 159 alongside) | 157 | 153 | 156 |

x86_64 builds whose target lacks AES-NI, PCLMULQDQ or AVX now detect them at
run time. With them, they use Zig's AES-GCM, built separately for those
instructions. Without them, they use Mbed TLS's AES-GCM, which uses AES-NI
by itself where it exists. A `-Dcpu=baseline` binary ran its tests (8
crypto, 94 stack) and an AES-GCM transfer under
`qemu-x86_64 -cpu qemu64` (no AES-NI, no AVX) and `-cpu Westmere` (AES-NI
without AVX). Outside the separately built AES-GCM, only Mbed TLS's
run-time-detected AES-NI code uses those instructions (checked with
`objdump`).

Release builds:

| Target | Flags | AES-GCM |
| --- | --- | --- |
| x86_64, distributed | `-Dcpu=baseline` (or `x86_64_v2`/`x86_64_v3`) | Picked at run time |
| x86_64, one known machine | Native | Zig's, chosen at build time; the binary needs that CPU |
| aarch64 macOS | Default (`apple_m1`) | Zig's |
| aarch64 Linux or Windows, generic | `-Dcpu=baseline` | Mbed TLS's, with its own detection of the crypto extensions |

## Benchmarks

`rtc-bench` on WSL2, Ryzen 5 5500, ReleaseFast, base a3fd092 against the
commit shown, alternating binaries per trial (`benchmarks/ab.sh`), medians.

At 36b0199 (per-channel admission), 3 trials on a quiet host:

| Workload | a3fd092 | 36b0199 |
| --- | ---: | ---: |
| Round trip p50 (µs) | 91.0 | 91.7 |
| Reliable 64 B (msg/s) | 1.868 M | 1.823 M (-2.4%, within run-to-run spread) |
| Reliable 1 KiB / 64 KiB / 256 KiB | | +1.8% / +2.9% / +1.0% (162 MiB/s at 256 KiB) |
| Unreliable 64 B | | +1.7% |
| `Connection` round trip p50 (µs) | 211 | 214 |
| `Connection` 64 B (msg/s) | 2.08 M | 1.90 M (-8.5%) |
| `Connection` 1 KiB | | +3.3% |
| Memory per connection at 500 (KiB) | 35.7 | 35.7 |

The `Connection` 64 B drop is the per-message overhead now charged against
the send buffer (`would_block` waits 3.5 k to 10.1 k): the queue holds fewer
tiny messages, as intended.

At 6466605 (the end of this pass), the host was not quiet. Both binaries
lost up to 30% from one trial to the next, and the same base binary ranged
from 81 to 111 MiB/s for 64 B messages across runs. Medians moved by -10% to
+25% in both directions with overlapping ranges, so these runs show no
regression and no improvement that can be told apart from noise. Memory per
connection at 500 connections was 35.7 KiB (35.9 at the base), and the
`Connection` round trip p99 was 331 µs (395 at the base). Raw data:
`benchmarks/results/benchmark-host-20261204-ab-a3fd092-6466605.jsonl` and
`...-ab2-...jsonl`. A quiet-host rerun is still needed for the SCTP changes
after 36b0199.

## Soak configurations

`rtc-bench soak <seconds> <connections>` (see
[benchmarks](../benchmarks/README.md)) keeps the connections busy with
reliable and unreliable traffic, replaces one every second, and checks every
reliable message. On Linux with a ReleaseFast build:

| Duration | Command | Status |
| --- | --- | --- |
| 1 hour | `rtc-bench soak 3600 50` | Done earlier: 60 min, no loss, reordering or failures |
| 8 hours | `rtc-bench soak 28800 50` | Not run |
| 24 hours | `rtc-bench soak 86400 200` | Not run |

## External verification still required

- Vanilla Bedrock clients on Windows, Xbox, mobile and console, through
  NetherNet signaling and Microsoft's TURN relays.
- nethernet-zig built on rtc-zig, run through its own tests and a Bifrost
  and Quark deployment.
- The CI workflow on hosted Windows, Linux and macOS runners.
- ARM64 (Linux and macOS) and a many-core Windows server.
- Cross-machine runs over real networks, with netem loss, delay and
  reordering.
- The 8-hour and 24-hour soaks.
