# NetherNet compatibility

NetherNet uses a worker per runtime. Each worker owns its peers, polls RTC
events and accepts signaling operations through `Runtime.post`. Application
threads send and receive through `Connection`. Its notification hook may
wake a consumer and must never wait for that consumer. A receive slice
remains borrowed until the next receive or destruction.

`sendBatchParts` admits every fragment before copying its one-byte segment
prefix and payload directly into the ring. `initial_send_queue` limits
initial capacity and `send_queue` caps growth. A runtime reading an old
ring keeps that storage until the current pump completes.

## API mapping

| libdatachannel | rtc-zig | Notes |
| --- | --- | --- |
| `rtcInitLogger`, `rtcLogLevel` | None | No logger. Use `Peer.stats`, `Connection.stats` and events. |
| `rtcSetThreadPoolSize` | `Runtime`, `Runtime.initShards` | One thread per runtime. Shards share a port on Linux only. |
| `rtcCreatePeerConnection`, `rtcConfiguration` | `Runtime.createPeer`, `Peer.Config` | STUN/TURN servers, ports, and SCTP settings go in `Peer.Config`. |
| `rtcSetSctpSettings`, `rtcSctpSettings` | `Peer.Config.sctp` | `send_buffer` is a memory budget that counts per-message overhead. See below. |
| `rtcSetLocalDescription`, `rtcGetLocalDescription`, local description callback | `createOffer`, `createAnswer`, `writeLocalDescription` | Synchronous; there is no callback. |
| `rtcSetRemoteDescription` | `setRemoteDescription` | |
| `rtcAddRemoteCandidate` | `addRemoteCandidate`, `endOfRemoteCandidates` | |
| Local candidate and gathering callbacks, `rtcGatheringState` | `Event.candidate`, `Event.gathering_complete` | |
| State and ICE state callbacks, `rtcState`, `rtcIceState` | `getState`, `iceState`, `Event.ice_state`, `Event.connected`, `Event.closed` | `closed` carries a `CloseReason`, which replaces the error callback. |
| `rtcCreateDataChannel(Ex)`, `rtcDataChannelInit`, `rtcReliability` | `createChannel(channel.Options)` | Ordered or unordered, `max_retransmits`, `max_lifetime_ms`, negotiated `id`, `protocol`, `priority`. |
| Data channel, open and closed callbacks, `rtcIsOpen`, `rtcIsClosed` | `Event.channel_open`, `Event.channel_closed`, `channelInfo(...).state` | |
| `rtcGetDataChannelLabel`, `Protocol`, `Reliability` | `channelInfo` | |
| Message callback | `Event.message`, `Connection.receive` | |
| `rtcSendMessage` | `Peer.send`, `Connection.send`, `Connection.sendBatch` | `sendBatch` queues all of a message's fragments or none, which matches nethernet-zig's rule that a partial send is fatal. |
| `rtcGetBufferedAmount` | `Peer.bufferedAmount`, `Connection.bufferedAmountOf` | Per channel. The `Connection` figure also counts what is still in its queue. |
| `rtcSetBufferedAmountLowThreshold` and its callback | `Peer.setBufferedAmountLowThreshold`, `Event.buffered_amount_low` | Only on `Peer`. `Connection` wakes blocked senders through `prepare`/`wait` instead. |
| `rtcSetSctpReceivePaused` | `pauseReceive`, `resumeReceive` | On `Peer` and `Connection`. |
| `rtcGetSctpUnackedAmount` | `Stats.bytes_unacknowledged`, `Connection.Stats.unacknowledged` | |
| `rtcGetRemoteMaxMessageSize` | `remoteMaxMessageSize` | |
| `rtcGetRemoteAddress`, `rtcGetLocalAddress` | `Stats.selected_remote`, `Runtime.localAddress` | |
| `rtcDeleteDataChannel` | `closeChannel` | Closes by stream reset (RFC 8831 section 6.7). |
| `rtcClosePeerConnection`, `rtcDeletePeerConnection` | `close`, `abort`, `Runtime.destroyPeer`, `Connection.release` | |
| `rtcSetUserPointer` | None needed | The caller owns its peers. `Peer.Notify` carries a context pointer. |

## Behavior differences

| Area | libdatachannel | rtc-zig | Effect on NetherNet |
| --- | --- | --- | --- |
| Threads | Callbacks on library threads | Events are polled on the runtime's thread. Other threads use `Connection`. | One worker drains events for all of its peers. |
| Send backpressure | Buffers without a hard limit; callers check the buffered amount | `send` fails at once with `WouldBlock`. One channel's share is capped, so at least a quarter of `send_buffer` stays free for the others. | A reliable backlog can't block `UnreliableDataChannel`. `WouldBlock` maps to nethernet-zig's existing buffered-amount check. |
| Per-channel limit | Caller-side `maximum_buffered_send` | `Connection.Options.channel_limit`, enforced in `sendBatch` | Admission checks this limit under the connection lock. |
| Largest message | `rtcGetRemoteMaxMessageSize` | `remoteMaxMessageSize`. `MessageTooLarge` for anything above the remote's limit or `largestSendable()`. | Same check as today. |
| Interleaving | Not offered | Offered by default, used only when the peer offers it | Bedrock (libwebrtc) is expected not to offer it, so DATA chunks are used, as with libdatachannel. |
| DTLS | 1.2 | 1.2, AES-GCM and ChaCha20-Poly1305 | Same as libdatachannel on Mbed TLS. |

## Status

| Check | Status |
| --- | --- |
| nethernet-zig's channel pair (`ReliableDataChannel` ordered and reliable, `UnreliableDataChannel` unordered with `maxRetransmits` 0) against itself, Pion, libdatachannel, and Chromium | Passing (`zig build interop`, `tests/peer.zig`) |
| Unreliable traffic while the reliable channel is backlogged | Passing (`tests/connection.zig`) |
| Following a client whose NAT rebinds | Passing (`tests/peer.zig`) |
| nethernet-zig built on rtc-zig | Implemented. See the integration tests in nethernet-zig. |
| Vanilla Minecraft Bedrock clients | Not tested. This is a release blocker. |
| Microsoft's NetherNet signaling and TURN relays | Not tested |
