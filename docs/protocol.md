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
| DTLS (RFC 6347) | Mbed TLS 3.6.7, both roles, ECDHE-ECDSA and ECDHE-RSA with AES-GCM and ChaCha20-Poly1305, extended master secret, anti-replay, MTU-sized flights, retransmission on the caller's clock, close_notify | DTLS 1.3, HelloVerifyRequest cookies, renegotiation |
| Fingerprints (RFC 8122) | SHA-1, SHA-224, SHA-256, SHA-384, SHA-512; the peer's leaf certificate must match one | |
| SCTP (RFC 9260, 8261) | Native: simultaneous open, cookies with collision handling, SACK with gap blocks and duplicates, delayed acknowledgements, RTO estimation, fast retransmit and recovery, congestion and flow control, zero-window probing, fragmentation, heartbeats, graceful shutdown and abort, CRC32C | Multihoming, I-DATA (RFC 8260), zero checksum (RFC 9653), restarts (a restart closes the association), adding streams |
| PR-SCTP (RFC 3758) | FORWARD-TSN, retransmission-count and lifetime policies | |
| Stream reset (RFC 6525) | Outgoing reset requests and responses, deferred incoming resets, in-progress results | Incoming SSN reset requests (answered with Denied), SSN/TSN reset |
| DCEP (RFC 8832) | OPEN and ACK, ordered delivery before the ACK, stream parity by DTLS role, negotiated channels, all channel types, empty messages (RFC 8831) | |

The `use_srtp` DTLS extension is negotiated without deriving keys, because
Pion and libdatachannel refuse handshakes without it.

## Interoperability

`zig build interop` runs a scripted session against an echo peer, once with
rtc-zig offering and once answering: in-band `ReliableDataChannel` and
`UnreliableDataChannel` (unordered, `maxRetransmits` 0), text and binary
messages from 0 to 65 536 bytes compared byte for byte, a channel closed by
stream reset, and a graceful SCTP and DTLS shutdown. Tested peers:

| Peer | Version | Result |
| --- | --- | --- |
| Pion | webrtc v4.2.26 | Pass, both roles |
| libdatachannel | v0.24.5, unpatched, Mbed TLS 3.6.7 | Pass, both roles |
| Chromium (libwebrtc, dcsctp) | Chrome for Testing 159.0.8154.6, headless | Pass, both roles |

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
  with Zig's C compiler on every target, and keeps cryptography in an audited
  library. Its entropy modules are left out; randomness comes from the
  caller's CSPRNG.
- **Shared socket.** Many peers share one UDP socket. STUN requests are routed
  by ICE ufrag and responses by transaction ID; an address becomes a route only
  after the peer's own check to it was answered, and a live peer's route is
  never taken over. Outbound connections that may share a remote address with
  another peer should use `dedicated_socket`.
- **Linux I/O.** Sockets are non-blocking and driven by `poll`, `recvmmsg`, and
  `sendmmsg`. Windows uses Winsock with `WSAPoll`; other POSIX systems use
  std.Io.

## Limitations

- Messages larger than one packet occupy the association until fully sent,
  since there is no I-DATA; RFC 8831 suggests keeping messages under 16 KiB
  for that reason.
- ICE-lite agents never check, so an authenticated request is all that
  validates an address, and on a shared socket the first one to arrive from an
  address keeps the route. Do not combine ICE-lite with a shared socket when
  clients are untrusted.
- Mbed TLS allocates through libc, outside the allocator given to `Peer`.
- Each runtime binds its own port; there is no `SO_REUSEPORT` sharding, so
  one runtime per core means one port per core.
- Connection setup costs about 2 ms of ECDHE and ECDSA per side on the
  runtime's thread, which bounds the setup rate of a single runtime.
- Host addresses must be configured or are taken from the bind address; the
  runtime does not enumerate interfaces.
- Tested on Windows 11 and Linux (WSL2, Ubuntu 24.04) on x86_64; macOS is
  untested.
- Verification so far: unit and simulation tests in Debug, ReleaseSafe, and
  ReleaseFast, deterministic mutational fuzzing, allocation-failure tests, and
  the interop runs above. Not yet done: sanitizers or race detection,
  coverage-guided fuzzing, long soak runs, and any run of the CI workflow.
