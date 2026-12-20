// Test-only Linux process measuring one or more independent clients.
// TestCaddyForwardProxy owns the test proxy, target and credentials.
package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/metacubex/naiveproxy-go"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func measure(phase string) {
	debug.FreeOSMemory()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	status, err := os.ReadFile("/proc/self/status")
	check(err)
	var rss, hwm string
	for _, s := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(s, "VmRSS:") {
			rss = strings.Fields(s)[1]
		}
		if strings.HasPrefix(s, "VmHWM:") {
			hwm = strings.Fields(s)[1]
		}
	}
	fmt.Printf("%s rss=%s KiB peak=%s KiB heap=%d KiB goroutines=%d\n", phase, rss, hwm, m.HeapAlloc>>10, runtime.NumGoroutine())
}

func exchange(c net.Conn, blocks int, payload, expected, got []byte) {
	done := make(chan error, 1)
	go func() {
		for i := 0; i < blocks; i++ {
			if n, e := c.Write(payload); e != nil {
				done <- e
				return
			} else if n != len(payload) {
				done <- io.ErrShortWrite
				return
			}
		}
		done <- nil
	}()
	for i := 0; i < blocks; i++ {
		_, err := io.ReadFull(c, got)
		check(err)
		if !bytes.Equal(got, expected) {
			panic("wrong payload")
		}
	}
	check(<-done)
}

func main() {
	protocol := os.Args[1]
	port, err := strconv.Atoi(os.Args[2])
	check(err)
	target := os.Args[3]
	roots, err := os.ReadFile(os.Args[4])
	check(err)
	cfg := naiveproxy.Config{Server: "origin.example", ServerName: "proxy.example", Port: port,
		Protocol: protocol, Username: "demo", Password: "pass", RootCAs: roots,
		Dialer: &net.Dialer{}, Resolve: func(_ context.Context, s string) (netip.Addr, error) {
			if s != "origin.example" {
				panic("unexpected DNS query")
			}
			return netip.MustParseAddr("127.0.0.1"), nil
		}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	const block = 64 * 1024
	payload, expected, got := make([]byte, block), make([]byte, block), make([]byte, block)
	for i := range payload {
		payload[i] = byte(i + 85)
		expected[i] = payload[i] ^ 0xb7
	}
	var clients []*naiveproxy.Client
	var streams []net.Conn
	add := func() {
		c, err := naiveproxy.NewClient(cfg)
		check(err)
		s, err := c.DialContext(ctx, "tcp", target)
		check(err)
		check(s.SetDeadline(time.Now().Add(5 * time.Minute)))
		exchange(s, 1, payload, expected, got)
		clients = append(clients, c)
		streams = append(streams, s)
	}
	measure("baseline")
	start := time.Now()
	add()
	fmt.Printf("first 64 KiB %s\n", time.Since(start))
	measure("one")
	// Warm the path before measuring sustained, simultaneous transmission.
	exchange(streams[0], 8, payload, expected, got)
	for i := 0; i < 3; i++ {
		const mb = 4
		start = time.Now()
		exchange(streams[0], mb*1024*1024/block, payload, expected, got)
		fmt.Printf("one stream %.2f MiB/s each way\n", mb/time.Since(start).Seconds())
	}
	measure("one-warm")
	for i := 1; i < 6; i++ {
		add()
	}
	measure("six")
	if len(os.Getenv("NAIVE_RELAY_MANY")) != 0 {
		for len(streams) < 64 {
			add()
			if len(streams)%8 == 0 {
				// Keep earlier tunnels live while a slower backend starts
				// new clients. Do this outside the throughput interval.
				for _, s := range streams {
					exchange(s, 1, payload[:1], expected[:1], got[:1])
				}
			}
		}
		// Verify the full data path on every tunnel before sampling.
		for _, s := range streams {
			exchange(s, 1, payload, expected, got)
		}
		measure("sixty-four")
	}
	for i, s := range streams {
		check(s.Close())
		check(clients[i].Close())
	}
	streams, clients = nil, nil
	measure("released")
	// A second collection can drop idle sync.Pool entries kept by the first.
	measure("released-second-gc")
}
