# Protocol support

rtc-zig implements the WebRTC data channel profile: one `m=application`
section with ICE, DTLS 1.2, and SCTP. There is no RTP, SRTP, or media.

| Area | Supported | Not supported |
| --- | --- | --- |
| ICE (RFC 8445) | Full and lite agents, both roles with tie-break and 487 handling, host, server-reflexive, peer-reflexive and relayed candidates, triggered checks, regular nomination, trickle (RFC 8838), restarts, IPv4 and IPv6 | Aggressive nomination, TCP candidates, mDNS (`.local`) candidates, which are skipped |
| Consent (RFC 7675) | Checks every 4-6 s, `disconnected` after 10 s without answers, failure after 30 s | |
| STUN (RFC 8489) | MESSAGE-INTEGRITY (HMAC-SHA1), FINGERPRINT, XOR addresses | MESSAGE-INTEGRITY-SHA256, SASLprep of long-term passwords |
| TURN (RFC 8656) | UDP allocations with long-term credentials, nonce refresh, permissions, ChannelBind and ChannelData, refreshes, deallocation | TCP and TLS transports to the server |
| SDP (RFC 8866, 9429) | Offers and answers with candidates, `max-message-size`, `sctp-port`, legacy `DTLS/SCTP` and `a=sctpmap`, rejection of unsupported media sections | Renegotiation that changes DTLS roles |
| DTLS (RFC 6347) | Mbed TLS 3.6.7, both roles, ECDHE-ECDSA and ECDHE-RSA with AES-GCM and ChaCha20-Poly1305, X25519, P-256 and P-384 key exchange, extended master secret, anti-replay, MTU-sized flights, retransmission on the caller's clock, close_notify | DTLS 1.3, HelloVerifyRequest cookies, renegotiation |
| Fingerprints (RFC 8122) | SHA-1, SHA-224, SHA-256, SHA-384, SHA-512; the peer's leaf certificate must match one | |
| SCTP (RFC 9260, 8261) | Native: simultaneous open, cookies with collision handling, SACK with gap blocks and duplicates, delayed acknowledgements, RTO estimation, fast retransmit and recovery, congestion and flow control, zero-window probing, fragmentation, heartbeats, graceful shutdown and abort, CRC32C, zero checksums over DTLS (RFC 9653) when the peer announces them, a send buffer shared fairly between streams (one stream holds at most three quarters) | Multihoming, restarts (a restart closes the association), adding streams |
| Interleaving (RFC 8260) | I-DATA and I-FORWARD-TSN, offered by default and used when the peer offers them too; streams take turns per chunk | Weighted fair queueing by DCEP priority (streams get equal turns) |
| PR-SCTP (RFC 3758) | FORWARD-TSN or I-FORWARD-TSN, retransmission-count and lifetime policies | |
| Stream reset (RFC 6525) | Outgoing reset requests and responses, two requests per RE-CONFIG chunk, repeated answers to retransmitted requests, deferred incoming resets, in-progress results | Incoming SSN reset requests (answered with Denied), SSN/TSN reset, events for a reset of all streams |
| DCEP (RFC 8832) | OPEN and ACK, ordered delivery before the ACK, stream parity by DTLS role, negotiated channels, all channel types, empty messages (RFC 8831); an OPEN that cannot become a channel resets its stream | Lifetimes over 65 535 ms, which are clamped |

The `use_srtp` DTLS extension is negotiated without deriving keys, because
Pion and libdatachannel refuse handshakes without it.

## Session boundaries

Trickled candidates may carry an ICE username fragment. A mismatch
with the active remote description is ignored. A signaling layer that
omits it must avoid replaying candidates across ICE restarts. On a
shared socket, an authenticated check for a new peer at an occupied
address triggers a consent challenge to the incumbent. Before the
server starts DTLS it ignores stale encrypted records from a previous
session at that address.

## Interoperability

`zig build interop` runs a scripted session against an echo peer with
rtc-zig offering and answering, each with and without offering message
interleaving: in-band `ReliableDataChannel` and
`UnreliableDataChannel` (unordered, `maxRetransmits` 0), text and binary
messages from 0 to 65 536 bytes compared byte for byte, a channel closed by
stream reset, and a graceful SCTP and DTLS shutdown. Tested peers:

| Peer | Version | Interleaving | Result |
| --- | --- | --- | --- |
| Pion | webrtc v4.2.26, sctp v1.12.0 | Negotiated (Pion offers it by default) | Pass, both roles, both modes |
| libdatachannel | v0.24.5, unpatched, Mbed TLS 3.6.7 | Not offered by the peer | Pass, both roles |
| Chromium (libwebrtc, dcsctp) | Chrome for Testing 159.0.8154.6, headless | Only with the `WebRTC-DataChannelMessageInterleaving` field trial (`peer.mjs -interleaving`) | Pass, both roles, both modes |

To test the rtc-zig TURN client with Pion, run the following commands from
the repository root on a host with IPv4 loopback aliases. The server binds
only to loopback and disallows non-loopback peers. The driver requires a
relayed selected pair in both roles, then runs the same loss and echo checks.

```sh
(cd interop/pion && go build -o ../../pion-test .)
zig build interop "-Dinterop-peer=./pion-test -turn"
```

Vanilla Minecraft Bedrock clients have not been tested. Their transport is
libwebrtc, so Chromium is the closest available proxy, but NetherNet signaling
and Bedrock's own configuration were not exercised.

## Design decisions

- **Sans-I/O core.** `Peer` takes datagrams and time and produces datagrams,
  events, and deadlines. `Runtime` adds sockets, a timer heap, and routing,
  without duplicating protocol logic.
- **Native SCTP.** zigouat/sctp was evaluated: it is a serious dcsctp-style
  port with I-DATA, but it requires Zig 0.17.1, has no published interop
  results, and allocates differently from what this stack needs.
- **Mbed TLS for DTLS.** It is the backend nethernet-zig already ships, builds
  with Zig's C compiler on every target, and keeps the protocol in an audited
  library. Its entropy modules are left out; randomness comes from the
  caller's CSPRNG. Its generic bignum ECDH and ECDSA are replaced through the
  `*_ALT` hooks by Zig's constant-time P-256, P-384, and X25519, which cut a
  handshake's CPU time more than three times. AES-GCM is Zig's as well,
  about twice as fast per record as Mbed TLS's, on CPUs with AES,
  carry-less multiply and, on x86_64, AVX instructions. x86_64 builds for a
  target without them (`-Dcpu=baseline`, which distributed builds should
  use) check the CPU at run time and otherwise fall back to Mbed TLS's
  AES-GCM. A binary built for the native CPU needs that CPU.
- **DTLS 1.2 only.** Mbed TLS 3.6.7 implements TLS 1.3 but refuses DTLS 1.3,
  and Pion's released DTLS (v3.1.15) is 1.2 with 1.3 still in progress on its
  main branch, so no peer tested here would negotiate 1.3. Adding it would
  mean an unaudited DTLS 1.3 stack or another TLS library; neither is
  justified while peers use 1.2.
- **Shared socket.** Many peers share one UDP socket. STUN requests are routed
  by ICE ufrag and responses by transaction ID; an address becomes a route only
  after the peer's own check to it was answered, and a live peer's route is
  never taken over. Outbound connections that may share a remote address with
  another peer should use `dedicated_socket`.
- **Shards.** On Linux, `Runtime.initShards` runs several single-threaded
  runtimes on one `SO_REUSEPORT` port. A classic BPF program steers each STUN
  message to the shard named by the first byte of our transaction ID or the
  first character of our ufrag. Once a peer's path is verified it gets a socket
  connected to the remote on the same port, and the kernel delivers the rest
  of its traffic to that socket. Shards share nothing, so there is no locking
  or cross-thread forwarding on the data path.
- **Threads.** A runtime and its peers belong to the thread that polls it.
  Other threads use `Runtime.post`, a lock-free queue of caller-owned tasks
  that run on the runtime's thread, with one wakeup per burst, or a
  `Connection` from `Runtime.attach`: two bounded per-peer queues under one
  lock, so sends fail at once with `WouldBlock` when full, receiving pauses
  the peer when the application falls behind, and a futex wakes waiters.
  Protocol state never leaves the runtime's thread.
- **Linux I/O.** Sockets are non-blocking and driven by `epoll`, `recvmmsg`,
  and `sendmmsg`, with an eventfd for wakeups. Windows uses Winsock with
  `WSAPoll`; other POSIX systems use std.Io.

## Limitations

- Message interleaving needs the peer to offer I-DATA. Pion does by
  default; libdatachannel and Chromium (without its field trial) do not, so
  with them a message larger than one packet still holds the association
  until fully sent. Vanilla Bedrock clients run libwebrtc and are expected
  to behave like Chromium, but that is untested. Interleaving never reorders
  messages on one stream, and does not remove queueing behind data already
  in flight: on loopback both modes show about 3 ms behind a busy 256 KiB
  stream, while on a 20 Mbit/s, 20 ms link with a 40-packet queue a ping's
  p50 drops from 188 ms to 27 ms (`hol` benchmark).
- ICE-lite agents never check, so an authenticated request is all that
  validates an address. `Runtime` refuses ICE-lite peers on the shared socket,
  and a lite agent keeps its first selected path, moving only once after an
  ICE restart. A remote that can renegotiate can still point its own
  session's traffic at another address once per restart, so use ICE-lite
  only with trusted signaling.
- Mbed TLS allocates through libc, outside the allocator given to `Peer`,
  as it takes no allocator context; `rtc.dtls.nativeAllocatedBytes()` reports
  what it holds.
- Shards need Linux; elsewhere, run one runtime per port. Each sharded peer
  holds one extra file descriptor for its connected socket. A sharded peer
  that answers with `answer_role = .server` may wait for one DTLS
  retransmission when the remote's ClientHello beats our own connectivity
  check.
- Host addresses must be configured or are taken from the bind address; the
  runtime does not enumerate interfaces.
- Chromium does not announce RFC 9653 zero checksums, so they only apply
  between rtc-zig peers or with Pion when enabled.
- Tested on Windows 11 and Linux (WSL2, Ubuntu 24.04) on x86_64; macOS is
  untested.
- Verification: unit, simulation, and multi-threaded tests in Debug,
  ReleaseSafe, and ReleaseFast on both systems, ThreadSanitizer on Linux
  (Mbed TLS included), deterministic mutational fuzzing, a randomized I-DATA
  and DATA receiver test that recounts every held byte, coverage-guided
  fuzzing of STUN, SDP, and SCTP with and without I-DATA
  (`zig build fuzz -Doptimize=ReleaseSafe --fuzz=2M`, no failures),
  allocation-failure tests, the interop runs above, and soaks of 35 and 60
  minutes (50 connections, one replaced per second, mixed traffic; no loss,
  reordering, or failures), and Valgrind memcheck (no errors or leaks) over
  connection churn and cross-thread round trips. Not yet done: long fuzzing
  campaigns, AddressSanitizer (unsupported by Zig 0.17),
  overnight soaks, and any hosted run of the CI workflow.
