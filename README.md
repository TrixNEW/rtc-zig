# rtc-zig

WebRTC data channels for Zig: ICE, DTLS, SCTP, and DCEP behind a Sans-I/O
peer, with an optional runtime that serves many peers from one UDP socket.

## Install

Requires Zig 0.17.0. Mbed TLS 3.6.7 is fetched and built by the package.

```sh
zig fetch --save git+https://github.com/TrixNEW/rtc-zig
```

```zig
const rtc = b.dependency("rtc", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("rtc", rtc.module("rtc"));
```

## Usage

```zig
var runtime: rtc.Runtime = undefined;
try runtime.init(gpa, io, .{ .bind = address, .host_addresses = &.{public_address} });
defer runtime.deinit();

const handle = try runtime.createPeer(.{ .certificate = &certificate, .seed = undefined }, .{});
const peer = runtime.peer(handle).?;
try peer.setRemoteDescription(runtime.now(), .offer, offer);
try peer.createAnswer(runtime.now(), &answer_writer);

while (true) {
    try runtime.poll(null);
    while (runtime.pollEvent()) |e| switch (e.event) {
        .message => |m| try runtime.peer(e.peer).?.send(m.channel, m.data, m.binary),
        .closed => runtime.destroyPeer(e.peer),
        else => {},
    };
}
```

`examples/server.zig` and `examples/client.zig` are a complete echo pair:
`zig build example-server` and `zig build example-client`. Other threads drive
a runtime through `Runtime.post`. Callers with their own event loop drive
`rtc.Peer` directly; its header documents ownership, threading,
backpressure, and failure semantics.

## Performance

Each implementation talking to itself over loopback with full DTLS and SCTP,
Linux (WSL2), Ryzen 5 5500, medians of 3 runs. rtc-zig is shown with a
CRC32c on every packet, as the others use with themselves; libdatachannel is
v0.24.5 unpatched on Mbed TLS 3.6.7, Pion is webrtc v4.2.26.

| Workload | rtc-zig | libdatachannel | Pion |
| --- | ---: | ---: | ---: |
| Round trip, 64 B, p50 / p99 (µs) | 91 / 136 | 325 / 423 | 158 / 332 |
| Reliable 64 B messages (per s) | 1304 k | 21 k | 485 k |
| Reliable 1 KiB (MiB/s) | 139 | 21 | 47 |
| Reliable 64 KiB (MiB/s) | 146 | 30 | 53 |
| CPU per 1 KiB message (µs) | 11 | 140 | 84 |
| One connection, fresh process (ms) | 2.2 | 9.8 | 4.6 |
| 500 concurrent connections (ms) | 469 | 1487 | 419 |
| Memory per peer at 500 connections (KiB) | 35 | 216 | 234 |

rtc-zig and Pion negotiate AES-128-GCM, unpatched libdatachannel
ChaCha20-Poly1305; rtc-zig on ChaCha20 is within 20% of the rtc-zig column.
Every rtc-zig row here runs one runtime per side; with two shards on one
port, 500 connections take 363 ms. Methodology, every
workload, shard and head-of-line results, the comparison with the previous
version, and raw data are in [benchmarks](benchmarks/README.md).

## Status

Interoperates with Pion, libdatachannel, and Chromium in both roles
(`zig build interop`). Tested on Windows 11 and Linux on x86_64. Protocol
coverage, design, and limitations are in [docs/protocol.md](docs/protocol.md).
The main ones:

- No SCTP message interleaving (RFC 8260): a small message waits behind a
  large one on the same connection, about 5 ms behind 256 KiB messages.
- DTLS 1.2 only. Mbed TLS allocates through libc, not the `Peer` allocator.
- Several cores on one port (`Runtime.initShards`) need Linux.
- Not yet tested against vanilla Minecraft Bedrock clients, on macOS, or in
  production, and the CI workflow has not run.

## License

Apache-2.0. Mbed TLS is Apache-2.0 as well.
