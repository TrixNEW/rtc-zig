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

`examples/server.zig` and `examples/client.zig` are a complete echo pair
(`zig build example-server`, `zig build example-client`).

Threads other than the runtime's use `Runtime.attach`, which returns a
`Connection`: `send` copies into a bounded queue and fails at once with
`error.WouldBlock` when it is full; `receive` reads from a bounded queue
whose filling pauses the peer's receive window; `prepare` and `wait` block
on a futex until there is work. `Runtime.post` runs arbitrary tasks on the
runtime's thread. Callers with their own event loop drive `rtc.Peer`
directly. The headers of `Peer.zig` and `Connection.zig` document ownership,
threading, backpressure, pause, and close semantics.

## Performance

Each implementation talking to itself over loopback with full DTLS and SCTP,
Linux (WSL2), Ryzen 5 5500, medians of 3 runs. rtc-zig is shown with a
CRC32c on every packet, as the others use with themselves; libdatachannel is
v0.24.5 unpatched on Mbed TLS 3.6.7, Pion is webrtc v4.2.26.

| Workload | rtc-zig | libdatachannel | Pion |
| --- | ---: | ---: | ---: |
| Round trip, 64 B, p50 / p99 (µs) | 92 / 136 | 319 / 425 | 150 / 347 |
| Reliable 64 B messages (per s) | 1801 k | 24 k | 428 k |
| Reliable 1 KiB (MiB/s) | 153 | 27 | 47 |
| Reliable 256 KiB (MiB/s) | 161 | 34 | 61 |
| CPU per 1 KiB message (µs) | 11 | 69 | 87 |
| One connection, fresh process (ms) | 2.4 | 10.1 | 4.3 |
| 500 concurrent connections (ms) | 412 | 1204 | 342 |
| Memory per peer at 500 connections (KiB) | 36 | 216 | 238 |

rtc-zig and Pion negotiate AES-128-GCM and message interleaving, unpatched
libdatachannel ChaCha20-Poly1305 without interleaving; rtc-zig on ChaCha20
is within 20% of the rtc-zig column. Pion sets up 500 simultaneous
connections faster than one rtc-zig runtime; two runtime shards on one port
take 367 ms. On a 20 Mbit/s link a 64-byte message behind 256 KiB
transfers on another channel waits 27 ms at the median with interleaving
and 188 ms without. Methodology, every workload, cross-thread and shard
results, the comparison with the previous version, soak and memory
findings, and raw data are in [benchmarks](benchmarks/README.md).

## Status

Interoperates with Pion, libdatachannel, and Chromium in both roles, with
and without SCTP message interleaving (`zig build interop`). Tested on
Windows 11 and Linux on x86_64. Protocol coverage, design, and limitations
are in [docs/protocol.md](docs/protocol.md). The main ones:

- Message interleaving (RFC 8260) needs the peer to offer it: Pion does,
  libdatachannel and Chromium (without a field trial) do not.
- DTLS 1.2 only, on Mbed TLS, whose allocations go through libc.
- Several cores on one port (`Runtime.initShards`) need Linux.
- Not yet tested against vanilla Minecraft Bedrock clients, on macOS, or in
  production, and the CI workflow has not run on a hosted runner. See
  [docs/readiness.md](docs/readiness.md) and, for the libdatachannel API that
  nethernet-zig uses, [docs/nethernet.md](docs/nethernet.md).

## Testing

Run `zig build unit-test` for library and crypto unit tests. To narrow a run,
use a test name substring, for example `zig build unit-test -Dtest-filter=loopback`.
Run `zig build test` without a filter for the full suite, including integration tests.

## License

Apache-2.0. Mbed TLS is Apache-2.0 as well.
