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

BENCHMARK_TABLE

## Status

Interoperates with Pion, libdatachannel, and Chromium in both roles
(`zig build interop`). Protocol coverage, interop details, and limitations are
in [docs/protocol.md](docs/protocol.md). Not yet tested against vanilla
Minecraft Bedrock clients or in production.

## License

Apache-2.0. Mbed TLS is Apache-2.0 as well.
