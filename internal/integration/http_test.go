package integration_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

// The destination transforms every byte, including the very first one.
// A server blindly reflecting a padded CONNECT stream cannot pass this test.
type targetServer struct {
	listener    net.Listener
	received    atomic.Int64
	connections atomic.Int32
	wg          sync.WaitGroup
}

func listenLoopback(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return l
}
func startTarget(t *testing.T) *targetServer {
	t.Helper()
	return startTargetWithTimeout(t, 40*time.Second)
}

func startTargetWithTimeout(t *testing.T, timeout time.Duration) *targetServer {
	t.Helper()
	s := &targetServer{listener: listenLoopback(t)}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := s.listener.Accept()
			if err != nil {
				return
			}
			s.connections.Add(1)
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(timeout))
				buf := make([]byte, 27331)
				for {
					n, err := c.Read(buf)
					if n > 0 {
						s.received.Add(int64(n))
						for i := 0; i < n; i++ {
							buf[i] ^= 0xb7
						}
						if _, werr := c.Write(buf[:n]); werr != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	t.Cleanup(func() { _ = s.listener.Close(); s.wg.Wait() })
	return s
}

func exerciseTunnel(ctx context.Context, c *naiveproxy.Client, dst string, seed int, blocks []int, halfClose bool) (int, error) {
	conn, err := c.DialContext(ctx, "tcp", dst)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err = conn.SetDeadline(deadline); err != nil {
		return 0, err
	}
	sent := 0
	for _, n := range blocks {
		block := make([]byte, n)
		for i := range block {
			block[i] = byte(i*73 + seed*13 + sent)
		}
		result := make(chan error, 1)
		go func() {
			if nw, err := conn.Write(block); err != nil {
				result <- err
			} else if nw != n {
				result <- io.ErrShortWrite
			} else {
				result <- nil
			}
		}()
		got := make([]byte, n)
		if nr, err := io.ReadFull(conn, got); err != nil {
			return sent, fmt.Errorf("read %d/%d after %d bytes: %w", nr, n, sent, err)
		}
		if err = <-result; err != nil {
			return sent, err
		}
		for i, v := range block {
			if got[i] != v^0xb7 {
				return sent, fmt.Errorf("unexpected byte at offset %d: got %02x want %02x", sent+i, got[i], v^0xb7)
			}
		}
		sent += n
	}
	if halfClose {
		if err = conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
			return sent, fmt.Errorf("CloseWrite: %w", err)
		}
		var tail [1]byte
		if n, err := conn.Read(tail[:]); n != 0 || err != io.EOF {
			return sent, fmt.Errorf("wanted EOF after FIN, got %d %v", n, err)
		}
	}
	return sent, nil
}

func exerciseRelay(t *testing.T, c *naiveproxy.Client, dst string, streams int, halfClose bool) int64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	blocks := []int{1, 99, 100, 201, 1023, 1024, 65535, 65536, 65537, 256*1024 + 7}
	var total atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			n, err := exerciseTunnel(ctx, c, dst, i, blocks, halfClose)
			if err != nil {
				t.Errorf("stream %d: %v", i, err)
				return
			}
			total.Add(int64(n))
		}(i)
	}
	wg.Wait()
	return total.Load()
}

func TestHTTPProxy(t *testing.T) {
	target := startTarget(t)
	proxy := listenLoopback(t)
	var workers sync.WaitGroup
	workers.Add(1)
	const streams = 8
	const destination = "[2001:db8::50]:443"
	go func() {
		defer workers.Done()
		for {
			downstream, err := proxy.Accept()
			if err != nil {
				return
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer downstream.Close()
				reader := bufio.NewReader(downstream)
				req, err := testutil.ReadRequest(reader)
				if err != nil {
					t.Error(err)
					return
				}
				for _, field := range []string{
					"CONNECT " + destination + " HTTP/1.1", "Host: " + destination,
					"Proxy-Connection: keep-alive", "Proxy-Authorization: Basic ZGVtbzpwYXNz",
					"X-Test: value", "padding-type-request: 1, 0",
				} {
					if !strings.Contains(req, field+"\r\n") {
						t.Errorf("missing field %q", field)
						return
					}
				}
				upstream, err := net.Dial("tcp", target.listener.Addr().String())
				if err != nil {
					t.Error(err)
					return
				}
				defer upstream.Close()
				_, _ = io.WriteString(downstream, "HTTP/1.1 200 OK\r\npadding-type-reply: 0\r\n\r\n")
				done := make(chan struct{})
				go func() { _, _ = io.Copy(upstream, reader); _ = upstream.(*net.TCPConn).CloseWrite(); close(done) }()
				_, _ = io.Copy(downstream, upstream)
				<-done
			}()
		}
	}()
	defer func() { _ = proxy.Close(); workers.Wait() }()
	cfg := proxyConfig("http")
	cfg.ExtraHeaders = "X-Test: value"
	cfg.Port = proxy.Addr().(*net.TCPAddr).Port
	var calls atomic.Int32
	cfg.Resolve = func(_ context.Context, name string) (netip.Addr, error) {
		if name != cfg.Server {
			return netip.Addr{}, testutil.ErrUnexpectedNetwork
		}
		calls.Add(1)
		return netip.MustParseAddr("::ffff:127.0.0.1"), nil
	}
	cfg.Dialer = testutil.DialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" || address != "127.0.0.1:"+strconv.Itoa(cfg.Port) {
			return nil, testutil.ErrUnexpectedNetwork
		}
		return (&net.Dialer{}).DialContext(ctx, network, address)
	})
	c, err := naiveproxy.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	want := exerciseRelay(t, c, destination, streams, true)
	if calls.Load() != streams || target.connections.Load() != streams || target.received.Load() != want || want == 0 {
		t.Fatalf("resolution calls %d, streams %d, target bytes %d, want %d", calls.Load(), target.connections.Load(), target.received.Load(), want)
	}
}
