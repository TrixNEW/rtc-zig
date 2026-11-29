// Interop peer for rtc-zig running in headless Chromium (libwebrtc with
// dcsctp). Same protocol as interop/pion: one JSON description line each way
// over stdin and stdout, every data channel message echoed back, exit when
// stdin closes.
//
//     node interop/browser/peer.mjs [-interleaving] -role=offer|answer
//
// `-interleaving` turns on dcsctp's message interleaving, which Chromium
// keeps behind a field trial.

import { chromium } from 'playwright';
import readline from 'node:readline';

const role = process.argv.includes('-role=offer') ? 'offer' : 'answer';
const args = ['--allow-loopback-in-peer-connection', '--disable-features=WebRtcHideLocalIpsWithMdns'];
if (process.argv.includes('-interleaving')) args.push('--force-fieldtrials=WebRTC-DataChannelMessageInterleaving/Enabled/');
// Loopback candidates and real host addresses instead of mDNS names, so the
// test can run against a peer bound to 127.0.0.1.
const browser = await chromium.launch({ args });
const page = await browser.newPage();
page.on('console', (m) => console.error('chromium:', m.text()));

const lines = readline.createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const readDescription = async () => JSON.parse((await lines.next()).value);

await page.evaluate(() => {
    const pc = new RTCPeerConnection();
    window.pc = pc;
    const echo = (dc) => {
        dc.binaryType = 'arraybuffer';
        dc.onopen = () => console.log(`open ${dc.label}`);
        dc.onclose = () => console.log(`closed ${dc.label}`);
        dc.onmessage = (e) => dc.send(e.data);
    };
    pc.ondatachannel = (e) => echo(e.channel);
    pc.onconnectionstatechange = () => console.log(`connection ${pc.connectionState}`);
    window.publish = async (description) => {
        await pc.setLocalDescription(description);
        if (pc.iceGatheringState !== 'complete') {
            await new Promise((done) => pc.addEventListener('icegatheringstatechange', () => pc.iceGatheringState === 'complete' && done()));
        }
        return { type: pc.localDescription.type, sdp: pc.localDescription.sdp };
    };
    window.echo = echo;
});

let local;
if (role === 'offer') {
    local = await page.evaluate(async () => {
        window.echo(pc.createDataChannel('ReliableDataChannel'));
        window.echo(pc.createDataChannel('UnreliableDataChannel', { ordered: false, maxRetransmits: 0 }));
        return window.publish(await pc.createOffer());
    });
    process.stdout.write(JSON.stringify(local) + '\n');
    const answer = await readDescription();
    await page.evaluate((d) => pc.setRemoteDescription(d), answer);
} else {
    const offer = await readDescription();
    local = await page.evaluate(async (d) => {
        await pc.setRemoteDescription(d);
        return window.publish(await pc.createAnswer());
    }, offer);
    process.stdout.write(JSON.stringify(local) + '\n');
}

// Remaining input only signals the end of the test.
for await (const _ of lines) {
}
await browser.close();
