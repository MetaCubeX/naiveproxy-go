package naiveproxy_test

import (
	"context"
	"log"
	"net"
	"net/netip"
	"time"

	"github.com/metacubex/naiveproxy-go"
)

func ExampleClient_DialContext() {
	// Connect to a fixed proxy IP and validate its DNS name.
	client, err := naiveproxy.NewClient(naiveproxy.Config{
		Server:     "192.0.2.10",
		Port:       443,
		ServerName: "proxy.example",
		Dialer:     &net.Dialer{},
		Resolve: func(_ context.Context, host string) (netip.Addr, error) {
			return netip.ParseAddr(host)
		},
	})
	if err != nil {
		log.Print(err)
		return
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, "tcp", "example.org:443")
	if err != nil {
		log.Print(err)
		return
	}
	defer conn.Close()

	// Use conn as a TCP stream to example.org:443.
}
