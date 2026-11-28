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
`zig build example-server` and `zig build example-client`. Callers with their
own event loop drive `rtc.Peer` directly; its header documents ownership,
threading, backpressure, and failure semantics.

## Performance

Each implementation talking to itself over loopback with full DTLS and SCTP.
Linux (WSL2), Ryzen 5 5500, medians of 3 runs. libdatachannel is v0.24.5
unpatched on Mbed TLS 3.6.7, Pion is webrtc v4.2.26.

| Workload | rtc-zig | libdatachannel | Pion |
| --- | ---: | ---: | ---: |
| Round trip, 64 B, p50 / p99 (µs) | 97 / 142 | 328 / 413 | 155 / 318 |
| Reliable 64 B messages (per s) | 585 k | 33 k | 346 k |
| Reliable 1 KiB (MiB/s) | 104 | 23 | 48 |
| Reliable 64 KiB (MiB/s) | 106 | 33 | 54 |
| CPU per 1 KiB message (µs) | 14 | 127 | 87 |
| One connection, fresh process (ms) | 4.6 | 9.6 | 4.5 |
| 500 concurrent connections (ms) | 2160 | 1249 | 400 |
| Memory per peer at 500 connections (KiB) | 39 | 215 | 241 |

rtc-zig and Pion negotiate AES-128-GCM; unpatched libdatachannel picks
ChaCha20-Poly1305; rtc-zig forced to ChaCha20 gives the same picture. Concurrent
setup runs on one thread per runtime, so it scales with runtimes, not cores. Methodology, all
workloads, and raw results are in [benchmarks](benchmarks/README.md).

## Status

Interoperates with Pion, libdatachannel, and Chromium in both roles
(`zig build interop`). Protocol coverage, interop details, and limitations are
in [docs/protocol.md](docs/protocol.md). Not yet tested against vanilla
Minecraft Bedrock clients or in production.

## License

Apache-2.0. Mbed TLS is Apache-2.0 as well.
