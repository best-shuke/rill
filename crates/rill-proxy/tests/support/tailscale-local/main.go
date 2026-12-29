package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"tailscale.com/derp/derpserver"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
)

func main() {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	url := fmt.Sprintf("https://127.0.0.1:%d", port)
	d := derpserver.New(key.NewNode(), log.Printf)
	mux := http.NewServeMux()
	mux.Handle("/derp", derpserver.Handler(d))
	mux.Handle("/derp/", derpserver.Handler(d))
	dm := &tailcfg.DERPMap{Regions: map[int]*tailcfg.DERPRegion{
		1: {RegionID: 1, RegionCode: "local", RegionName: "local", Nodes: []*tailcfg.DERPNode{
			{Name: "1a", RegionID: 1, HostName: "localhost", IPv4: "127.0.0.1", IPv6: "none", DERPPort: port, STUNPort: -1},
		}},
	}}
	tc := &testcontrol.Server{
		AllNodesSameUser: true, RequireAuthKey: "tskey-auth-local",
		ExplicitBaseURL: url, DERPMap: dm, MagicDNSDomain: "rill.test",
	}
	mux.Handle("/", tc)
	fmt.Println(url)
	s := &http.Server{Handler: mux, TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}}
	log.Fatal(s.ServeTLS(ln, "server.pem", "key.pem"))
}
