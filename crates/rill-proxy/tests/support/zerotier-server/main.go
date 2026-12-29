// Test-only ZeroTier peer. The only physical socket is bound to loopback.
// The upstream path classifier excludes 127/8, so label the in-memory
// transport with a TEST-NET address, preserving the actual UDP port.
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	zt "github.com/metacubex/zerotier-go"
	"log"
	"net"
	"net/netip"
	"os"
	"time"
)

var network uint64 = 0xff0a000000000001

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
func world(id zt.Identity, endpoint netip.AddrPort) zt.World {
	return zt.World{Type: zt.WorldTypePlanet, ID: 1, Timestamp: 1, Roots: []zt.WorldRoot{{Identity: id, Endpoints: []netip.AddrPort{endpoint}}}}
}
func ip(id zt.Identity) netip.Addr {
	if network&1 == 0 {
		return zt.SixPlaneAddress(network, id.Address()).Addr()
	}
	a := id.Address().Bytes()
	return netip.AddrFrom4([4]byte{10, a[2], a[3], a[4]})
}
func main() {
	if len(os.Args) > 2 && os.Args[2] == "ff0000ffff000000" {
		network = 0xff0000ffff000000
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(err)
	defer udp.Close()
	server, err := zt.GenerateIdentity()
	check(err)
	client, err := zt.GenerateIdentity()
	check(err)
	local := udp.LocalAddr().(*net.UDPAddr).AddrPort()
	planet, err := world(server, local).Serialize()
	check(err)
	check(os.WriteFile(os.Args[1], planet, 0600))
	w := world(server, netip.MustParseAddrPort("192.0.2.1:9993"))
	frames := make(chan zt.Frame, 16)
	node, err := zt.NewNode(zt.NodeConfig{Identity: server, Planet: &w,
		Sender: zt.WireSenderFunc(func(_ int64, remote netip.AddrPort, p []byte) error {
			if remote.Addr() != netip.MustParseAddr("192.0.2.2") {
				return nil
			}
			_, err := udp.WriteToUDPAddrPort(p, netip.AddrPortFrom(local.Addr(), remote.Port()))
			return err
		}), OnFrame: func(f zt.Frame) { frames <- f }})
	check(err)
	check(node.Join(network))
	fmt.Println(client.SecretString(), ip(client), ip(server))
	go func() {
		for now := range time.Tick(100 * time.Millisecond) {
			node.ProcessBackgroundTasks(now)
		}
	}()
	go func() {
		input := bufio.NewScanner(os.Stdin)
		for f := range frames {
			fmt.Printf("%x\n", f.Payload)
			if !input.Scan() {
				return
			}
			if input.Text() == "" {
				continue
			}
			data, err := hex.DecodeString(input.Text())
			check(err)
			check(node.SendFrame(network, f.Source, f.EtherType, data))
		}
	}()
	buf := make([]byte, 65536)
	for {
		n, remote, err := udp.ReadFromUDPAddrPort(buf)
		check(err)
		from := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.2"), remote.Port())
		if err := node.ProcessWirePacket(1, from, buf[:n], time.Now()); err != nil {
			log.Println(err)
		}
	}
}
