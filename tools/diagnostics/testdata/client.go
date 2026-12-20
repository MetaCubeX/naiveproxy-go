// Test-only client for tools/diagnostics/compare.py. Both builds send identical
// requests, one through Go and the other through the original Naive binary.
package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/metacubex/naiveproxy-go"
)

type dialer struct{ expected string }

func (d dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if address != d.expected {
		return nil, fmt.Errorf("unexpected network access to %s", address)
	}
	return new(net.Dialer).DialContext(ctx, network, address)
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	proto, port, mode := os.Args[1], os.Args[2], os.Args[3]
	n, err := strconv.Atoi(port)
	check(err)
	root, err := os.ReadFile(os.Args[4])
	check(err)
	cfg := naiveproxy.Config{Protocol: proto, Server: "origin.example", ServerName: "proxy.example",
		Port: n, RootCAs: root, Username: "demo?é", Password: "pa=ss/,;:+#@",
		ExtraHeaders: "X-Probe: first\r\nX-Extra: value\r\nx-probe: last",
		Dialer:       dialer{"127.0.0.1:" + port},
		Resolve: func(_ context.Context, host string) (netip.Addr, error) {
			if host != "origin.example" {
				return netip.Addr{}, fmt.Errorf("unexpected resolution of %s", host)
			}
			return netip.MustParseAddr("127.0.0.1"), nil
		}}
	client, err := naiveproxy.NewClient(cfg)
	check(err)
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	dest := []string{"Target.Example:443", "[2001:db8::10]:8080", "192.0.2.2:9000"}
	if mode == "resources" {
		dest = dest[:1]
	}
	for index, addr := range dest {
		c, err := client.DialContext(ctx, "tcp", addr)
		check(err)
		check(c.SetDeadline(time.Now().Add(10 * time.Second)))
		for j, n := range []int{1, 99, 100, 201, 1023, 1024, 44, 57, 4096, 127} {
			want := bytes.Repeat([]byte{byte(0x30 + j + index*16)}, n)
			nw, err := c.Write(want)
			check(err)
			if nw != n {
				panic("short write")
			}
			got := make([]byte, len(want))
			_, err = io.ReadFull(c, got)
			check(err)
			if !bytes.Equal(got, want) {
				panic("payload mismatch")
			}
		}
		_ = c.Close()
	}
}
