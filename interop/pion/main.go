// Command pion is an interop peer for rtc-zig. It exchanges one description
// over stdin and stdout as JSON lines, echoes every data channel message back
// on the channel it arrived on, and exits when stdin closes.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"

	"github.com/pion/ice/v4"
	"github.com/pion/turn/v5"
	"github.com/pion/webrtc/v4"
)

func main() {
	role := flag.String("role", "answer", "offer or answer")
	zeroChecksum := flag.Bool("zero-checksum", false, "negotiate RFC 9653 zero checksums")
	relay := flag.Bool("turn", false, "require rtc-zig to connect through a loopback TURN server")
	flag.Parse()

	var settings webrtc.SettingEngine
	settings.EnableSCTPZeroChecksum(*zeroChecksum)
	settings.SetNetworkTypes([]webrtc.NetworkType{webrtc.NetworkTypeUDP4})
	settings.SetIncludeLoopbackCandidate(true)
	settings.SetIPFilter(func(ip net.IP) bool { return ip.IsLoopback() })
	settings.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	if *relay {
		addr := net.IPv4(127, 0, 0, 2)
		listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
		check(err)
		server, err := turn.NewServer(turn.ServerConfig{
			Realm: "test",
			AuthHandler: func(r *turn.RequestAttributes) (string, []byte, bool) {
				return "rtc", turn.GenerateAuthKey("rtc", "test", "loopback"), r.Username == "rtc"
			},
			PacketConnConfigs: []turn.PacketConnConfig{{
				PacketConn:            listener,
				PermissionHandler:     func(_ net.Addr, ip net.IP) bool { return ip.IsLoopback() },
				RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{RelayAddress: addr, Address: addr.String()},
			}},
		})
		check(err)
		defer server.Close()
		settings.SetRemoteIPFilter(func(ip net.IP) bool { return ip.Equal(addr) })
		fmt.Println(listener.LocalAddr().(*net.UDPAddr).Port)
	}
	api := webrtc.NewAPI(webrtc.WithSettingEngine(settings))

	pc, err := api.NewPeerConnection(webrtc.Configuration{})
	check(err)

	pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		fmt.Fprintln(os.Stderr, "pion: connection", state)
		if state == webrtc.PeerConnectionStateFailed {
			os.Exit(1)
		}
	})
	echo := func(dc *webrtc.DataChannel) {
		dc.OnOpen(func() { fmt.Fprintln(os.Stderr, "pion: open", dc.Label()) })
		dc.OnClose(func() { fmt.Fprintln(os.Stderr, "pion: closed", dc.Label()) })
		dc.OnMessage(func(m webrtc.DataChannelMessage) {
			if m.IsString {
				_ = dc.SendText(string(m.Data))
			} else {
				_ = dc.Send(m.Data)
			}
		})
	}
	pc.OnDataChannel(echo)

	lines := bufio.NewReader(os.Stdin)
	if *role == "offer" {
		unordered, none := false, uint16(0)
		reliable, err := pc.CreateDataChannel("ReliableDataChannel", nil)
		check(err)
		unreliable, err := pc.CreateDataChannel("UnreliableDataChannel", &webrtc.DataChannelInit{Ordered: &unordered, MaxRetransmits: &none})
		check(err)
		echo(reliable)
		echo(unreliable)

		offer, err := pc.CreateOffer(nil)
		check(err)
		publish(pc, offer)
		pc.SetRemoteDescription(read(lines))
	} else {
		check(pc.SetRemoteDescription(read(lines)))
		answer, err := pc.CreateAnswer(nil)
		check(err)
		publish(pc, answer)
	}

	_, _ = io.Copy(io.Discard, lines)
	check(pc.Close())
}

func publish(pc *webrtc.PeerConnection, description webrtc.SessionDescription) {
	gathered := webrtc.GatheringCompletePromise(pc)
	check(pc.SetLocalDescription(description))
	<-gathered
	line, err := json.Marshal(pc.LocalDescription())
	check(err)
	fmt.Println(string(line))
}

func read(lines *bufio.Reader) webrtc.SessionDescription {
	line, err := lines.ReadBytes('\n')
	check(err)
	var description webrtc.SessionDescription
	check(json.Unmarshal(line, &description))
	return description
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "pion:", err)
		os.Exit(1)
	}
}
