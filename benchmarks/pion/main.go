//go:build linux

// Command pion-bench is the Pion side of the transport benchmarks. Same
// workloads and JSON output as benchmarks/rtc.zig: two peer connections in
// one process over loopback, with DTLS and SCTP.
//
//	pion-bench rtt <round trips>
//	pion-bench throughput <message size> <seconds> [reliable|unreliable]
//	pion-bench connect <connections>
//	pion-bench connect-serial <connections>
package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/webrtc/v4"
)

var api *webrtc.API

func main() {
	if len(os.Args) < 3 {
		fail("usage: pion-bench rtt|throughput|connect ...")
	}
	var settings webrtc.SettingEngine
	settings.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
	settings.SetIncludeLoopbackCandidate(true)
	settings.SetIPFilter(func(ip net.IP) bool { return ip.IsLoopback() })
	settings.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	api = webrtc.NewAPI(webrtc.WithSettingEngine(settings))

	switch os.Args[1] {
	case "rtt":
		rtt(atoi(os.Args[2]))
	case "throughput":
		reliable := len(os.Args) < 5 || os.Args[4] == "reliable"
		throughput(atoi(os.Args[2]), atoi(os.Args[3]), reliable)
	case "connect":
		connect(atoi(os.Args[2]))
	case "connect-serial":
		connectSerial(atoi(os.Args[2]))
	default:
		fail("unknown workload")
	}
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	check(err)
	return n
}

func check(err error) {
	if err != nil {
		fail(err.Error())
	}
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, "pion bench:", message)
	os.Exit(1)
}

func cpuTime() time.Duration {
	var usage syscall.Rusage
	check(syscall.Getrusage(syscall.RUSAGE_SELF, &usage))
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}

func residentBytes() uint64 {
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	var size, resident uint64
	fmt.Sscanf(string(data), "%d %d", &size, &resident)
	return resident * uint64(os.Getpagesize())
}

type pair struct {
	a, b                   *webrtc.PeerConnection
	reliableA, unreliableA *webrtc.DataChannel
	reliableB, unreliableB atomic.Pointer[webrtc.DataChannel]
	started, ready         time.Time
	readyOnce              sync.Once
	done                   chan struct{}
	openOnB                atomic.Int32
	onMessage              atomic.Pointer[func(*webrtc.DataChannel, webrtc.DataChannelMessage)]
}

func newPair() *pair {
	p := &pair{done: make(chan struct{})}
	var err error
	p.a, err = api.NewPeerConnection(webrtc.Configuration{})
	check(err)
	p.b, err = api.NewPeerConnection(webrtc.Configuration{})
	check(err)
	p.started = time.Now()

	p.b.OnDataChannel(func(dc *webrtc.DataChannel) {
		if dc.Label() == "ReliableDataChannel" {
			p.reliableB.Store(dc)
		} else {
			p.unreliableB.Store(dc)
		}
		dc.OnOpen(func() {
			if p.openOnB.Add(1) == 2 {
				p.readyOnce.Do(func() { p.ready = time.Now(); close(p.done) })
			}
		})
		dc.OnMessage(func(m webrtc.DataChannelMessage) {
			if f := p.onMessage.Load(); f != nil {
				(*f)(dc, m)
			}
		})
	})

	p.reliableA, err = p.a.CreateDataChannel("ReliableDataChannel", nil)
	check(err)
	unordered, none := false, uint16(0)
	p.unreliableA, err = p.a.CreateDataChannel("UnreliableDataChannel", &webrtc.DataChannelInit{Ordered: &unordered, MaxRetransmits: &none})
	check(err)
	for _, dc := range []*webrtc.DataChannel{p.reliableA, p.unreliableA} {
		dc := dc
		dc.OnMessage(func(m webrtc.DataChannelMessage) {
			if f := p.onMessage.Load(); f != nil {
				(*f)(dc, m)
			}
		})
	}

	offer, err := p.a.CreateOffer(nil)
	check(err)
	gatheredA := webrtc.GatheringCompletePromise(p.a)
	check(p.a.SetLocalDescription(offer))
	<-gatheredA
	check(p.b.SetRemoteDescription(*p.a.LocalDescription()))
	answer, err := p.b.CreateAnswer(nil)
	check(err)
	gatheredB := webrtc.GatheringCompletePromise(p.b)
	check(p.b.SetLocalDescription(answer))
	<-gatheredB
	check(p.a.SetRemoteDescription(*p.b.LocalDescription()))
	return p
}

func (p *pair) wait() {
	select {
	case <-p.done:
	case <-time.After(300 * time.Second):
		fail("connect timeout")
	}
	for p.reliableA.ReadyState() != webrtc.DataChannelStateOpen || p.unreliableA.ReadyState() != webrtc.DataChannelStateOpen {
		time.Sleep(200 * time.Microsecond)
	}
}

func percentile(sorted []time.Duration, p float64) float64 {
	return float64(sorted[int(float64(len(sorted)-1)*p/100)].Nanoseconds()) / 1000
}

func rtt(count int) {
	p := newPair()
	p.wait()
	echoed := make(chan uint64, 1)
	f := func(dc *webrtc.DataChannel, m webrtc.DataChannelMessage) {
		if dc == p.reliableA {
			echoed <- binary.LittleEndian.Uint64(m.Data)
			return
		}
		_ = dc.Send(m.Data)
	}
	p.onMessage.Store(&f)

	samples := make([]time.Duration, 0, count)
	message := make([]byte, 64)
	cpuStart := cpuTime()
	for i := 0; i < count+200; i++ {
		binary.LittleEndian.PutUint64(message, uint64(i))
		sent := time.Now()
		check(p.reliableA.Send(message))
		for <-echoed != uint64(i) {
		}
		if i >= 200 {
			samples = append(samples, time.Since(sent))
		}
	}
	cpu := cpuTime() - cpuStart
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
	fmt.Printf("{\"implementation\":\"pion\",\"workload\":\"rtt\",\"count\":%d,\"p50_us\":%.3f,\"p95_us\":%.3f,\"p99_us\":%.3f,\"p999_us\":%.3f,\"cpu_us_per_round_trip\":%.3f}\n",
		count, percentile(samples, 50), percentile(samples, 95), percentile(samples, 99), percentile(samples, 99.9),
		float64(cpu.Nanoseconds())/1000/float64(count))
}

func throughput(size, seconds int, reliable bool) {
	p := newPair()
	p.wait()
	var received, outOfOrder, corrupt atomic.Uint64
	var first, last atomic.Int64
	var expected uint64
	f := func(dc *webrtc.DataChannel, m webrtc.DataChannelMessage) {
		if dc == p.reliableA || dc == p.unreliableA {
			return
		}
		if len(m.Data) != size {
			corrupt.Add(1)
			return
		}
		seq := binary.LittleEndian.Uint64(m.Data)
		if seq < expected {
			outOfOrder.Add(1)
		}
		expected = seq + 1
		now := time.Now().UnixNano()
		first.CompareAndSwap(0, now)
		last.Store(now)
		received.Add(1)
	}
	p.onMessage.Store(&f)

	dc := p.reliableA
	if !reliable {
		dc = p.unreliableA
	}
	const high, low = 1 << 20, 256 << 10
	lowSignal := make(chan struct{}, 1)
	dc.SetBufferedAmountLowThreshold(low)
	dc.OnBufferedAmountLow(func() {
		select {
		case lowSignal <- struct{}{}:
		default:
		}
	})

	message := make([]byte, size)
	var sent uint64
	cpuStart := cpuTime()
	start := time.Now()
	for time.Since(start) < time.Duration(seconds)*time.Second {
		binary.LittleEndian.PutUint64(message, sent)
		check(dc.Send(message))
		sent++
		if dc.BufferedAmount() > high {
			select {
			case <-lowSignal:
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	time.Sleep(500 * time.Millisecond)
	cpu := cpuTime() - cpuStart
	got := received.Load()
	elapsed := float64(last.Load()-first.Load()) / 1e9
	if elapsed <= 0 {
		elapsed = 1e-9
	}
	fmt.Printf("{\"implementation\":\"pion\",\"workload\":\"throughput\",\"size\":%d,\"reliable\":%t,\"sent\":%d,\"received\":%d,\"messages_per_second\":%.3f,\"mib_per_second\":%.3f,\"delivery_rate\":%.3f,\"out_of_order\":%d,\"corrupt\":%d,\"cpu_us_per_message\":%.3f}\n",
		size, reliable, sent, got, float64(got)/elapsed, float64(got)*float64(size)/elapsed/(1024*1024),
		float64(got)/float64(max(sent, 1)), outOfOrder.Load(), corrupt.Load(), float64(cpu.Nanoseconds())/1000/float64(max(got, 1)))
}

func connect(count int) {
	rssBefore := residentBytes()
	cpuStart := cpuTime()
	start := time.Now()
	pairs := make([]*pair, count)
	var wg sync.WaitGroup
	for i := range pairs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			pairs[i] = newPair()
		}(i)
	}
	wg.Wait()
	for _, p := range pairs {
		p.wait()
	}
	total := time.Since(start)
	cpu := cpuTime() - cpuStart
	time.Sleep(time.Second)
	rssAfter := residentBytes()

	latency := make([]time.Duration, count)
	for i, p := range pairs {
		latency[i] = p.ready.Sub(p.started)
	}
	sort.Slice(latency, func(i, j int) bool { return latency[i] < latency[j] })
	growth := float64(0)
	if rssAfter > rssBefore {
		growth = float64(rssAfter - rssBefore)
	}
	fmt.Printf("{\"implementation\":\"pion\",\"workload\":\"connect\",\"connections\":%d,\"total_ms\":%.3f,\"connections_per_second\":%.3f,\"p50_ms\":%.3f,\"p99_ms\":%.3f,\"rss_per_connection_kib\":%.3f,\"cpu_ms_per_connection\":%.3f}\n",
		count, float64(total.Nanoseconds())/1e6, float64(count)/total.Seconds(), percentile(latency, 50)/1000, percentile(latency, 99)/1000,
		growth/1024/float64(count*2), float64(cpu.Nanoseconds())/1e6/float64(count))
}

// connectSerial connects one pair at a time, so each latency is measured alone and warm.
func connectSerial(count int) {
	latency := make([]time.Duration, count)
	for i := range latency {
		p := newPair()
		p.wait()
		latency[i] = p.ready.Sub(p.started)
		check(p.a.Close())
		check(p.b.Close())
	}
	sort.Slice(latency, func(i, j int) bool { return latency[i] < latency[j] })
	fmt.Printf("{\"implementation\":\"pion\",\"workload\":\"connect-serial\",\"connections\":%d,\"p50_ms\":%.3f,\"p99_ms\":%.3f,\"max_ms\":%.3f}\n",
		count, percentile(latency, 50)/1000, percentile(latency, 99)/1000, percentile(latency, 100)/1000)
}
