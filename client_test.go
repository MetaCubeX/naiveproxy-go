package naiveproxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

func sampleConfig() Config {
	return Config{Protocol: "http", Server: "origin.example", ServerName: "proxy.example", Port: 8443,
		Resolve: func(ctx context.Context, host string) (netip.Addr, error) {
			if host != "origin.example" {
				return netip.Addr{}, testutil.ErrUnexpectedNetwork
			}
			return netip.MustParseAddr("2001:db8::1"), nil
		},
		Dialer: testutil.DialFunc(func(context.Context, string, string) (net.Conn, error) { return nil, testutil.ErrUnexpectedNetwork }),
	}
}

func TestConfig(t *testing.T) {
	cfg := sampleConfig()
	// The upstream integer is signed 32-bit even on 64-bit hosts.
	overflow := int64(1) << 31
	cfg.InsecureConcurrency = int(overflow)
	if c, err := NewClient(cfg); err == nil {
		_ = c.Close()
		t.Fatal("accepted overflowing partition count")
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Dialer = nil }, func(c *Config) { c.Resolve = nil },
		func(c *Config) { c.Protocol = "socks" }, func(c *Config) { c.Server = "" }, func(c *Config) { c.Port = 65536 },
		func(c *Config) { c.Port = 0 }, func(c *Config) { c.ServerName = "host/path" },
		func(c *Config) { c.ServerName = "fe80::1%eth0" }, func(c *Config) { c.InsecureConcurrency = -1 },
		func(c *Config) { c.RootCAs = []byte("not a cert"); c.Protocol = "https" },
	} {
		cfg := sampleConfig()
		change(&cfg)
		if c, err := NewClient(cfg); err == nil {
			_ = c.Close()
			t.Fatal("accepted malformed configuration")
		}
	}
	for _, host := range []string{"127.0.0.1", "2001:db8::f", "proxy.EXAMPLE", "proxy.example."} {
		cfg := sampleConfig()
		cfg.Server = host
		cfg.ServerName = ""
		cfg.Protocol = ""
		c, err := NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if c.config.Protocol != "https" || c.config.ServerName != host || c.proxy != nil {
			t.Fatal(c.config)
		}
		_ = c.Close()
		if _, err = c.DialContext(context.Background(), "tcp", "dst:80"); !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	}
}

func TestRequestEndpoint(t *testing.T) {
	for address, want := range map[string]string{
		"TeSt.example:443": "test.example:443", "[2001:0db8::3]:80": "[2001:db8::3]:80",
		"[::ffff:192.0.2.1]:8080": "[::ffff:c000:201]:8080", "0x7f.1:65535": "127.0.0.1:65535",
		"name.example.:81": "name.example.:81", "sp.udp-over-tcp.arpa:0": "sp.udp-over-tcp.arpa:0",
	} {
		endpoint, err := requestEndpoint(address)
		if err != nil || base.HostPortPairFromSchemeHostPort(endpoint).ToString() != want {
			t.Errorf("%q => %v, %v", address, endpoint, err)
		}
	}
	cfg := sampleConfig()
	c, _ := NewClient(cfg)
	defer c.Close()
	ctx := context.Background()
	for _, bad := range []string{":80", "a", "a:http", "a:", "a:65536", "a:-80", "[::1%lo]:80", "a\r\nX: y:80", "a%0d%0aX:80", "a/b:80", strings.Repeat("a", 256) + ":80"} {
		if _, err := c.DialContext(ctx, "tcp", bad); err == nil || c.proxy != nil {
			t.Fatalf("invalid address %q reached transport: %v", bad, err)
		}
	}
	if _, err := c.DialContext(ctx, "udp", "dst:80"); !errors.Is(err, net.UnknownNetworkError("udp")) {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.DialContext(canceled, "tcp", "dst:80"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestNetworkPolicy(t *testing.T) {
	cfg := sampleConfig()
	var dials atomic.Int32
	cfg.Dialer = testutil.DialFunc(func(context.Context, string, string) (net.Conn, error) { dials.Add(1); return nil, nil })
	for _, bad := range []error{testutil.ErrUnexpectedNetwork, nil} {
		cfg.Resolve = func(context.Context, string) (netip.Addr, error) { return netip.Addr{}, bad }
		if _, err := cfg.resolveProxy(context.Background()); err == nil || bad != nil && !errors.Is(err, bad) {
			t.Fatal(err)
		}
	}
	if dials.Load() != 0 {
		t.Fatal("dialed without a usable resolution")
	}
	cfg.Resolve = sampleConfig().Resolve
	endpoint, err := cfg.resolveProxy(context.Background())
	addr := endpoint.AddrPort
	if err != nil || addr.String() != "[2001:db8::1]:8443" {
		t.Fatal(addr, err)
	}
	if _, err := cfg.dialEndpoint(context.Background(), "udp", addr); err == nil {
		t.Fatal("nil socket accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	a, b := net.Pipe()
	defer b.Close()
	cfg.Dialer = testutil.DialFunc(func(context.Context, string, string) (net.Conn, error) { cancel(); return a, nil })
	if _, err := cfg.dialEndpoint(ctx, "tcp", addr); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := b.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal(err)
	}
}

func pipeProxy(fn func(net.Conn, *bufio.Reader, string)) testutil.DialFunc {
	return func(ctx context.Context, n, a string) (net.Conn, error) {
		if n != "tcp" || a != "[2001:db8::1]:8443" {
			return nil, fmt.Errorf("unexpected dial %s %s", n, a)
		}
		c, s := net.Pipe()
		go func() {
			defer s.Close()
			_ = s.SetDeadline(time.Now().Add(10 * time.Second))
			r := bufio.NewReader(s)
			if request, err := testutil.ReadRequest(r); err == nil {
				fn(s, r, request)
			}
		}()
		return c, nil
	}
}

func echoConn(s net.Conn, r *bufio.Reader, request string) {
	_, _ = io.WriteString(s, "HTTP/1.1 200 Connection established\r\n\r\n")
	// Go 1.20 bufio.Reader.WriteTo first does a zero-length write,
	// which blocks on an unbuffered net.Pipe.
	_, _ = io.Copy(s, struct{ io.Reader }{r})
}

func TestConnectJobHandoff(t *testing.T) {
	for _, tc := range []struct {
		name, address     string
		concurrency, want int
	}{
		{"same-group", "DST.EXAMPLE:443", 1, 1},
		{"different-host", "other.example:443", 1, 0},
		{"different-port", "dst.example:444", 1, 0},
		{"different-partition", "dst.example:443", 2, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var count atomic.Int32
			var started, release [2]chan struct{}
			for i := range release {
				started[i] = make(chan struct{})
				release[i] = make(chan struct{})
			}
			cfg := sampleConfig()
			cfg.InsecureConcurrency = tc.concurrency
			cfg.Dialer = pipeProxy(func(peer net.Conn, r *bufio.Reader, request string) {
				i := count.Add(1) - 1
				if i >= 2 {
					t.Error("extra job after TCP connection")
					return
				}
				close(started[i])
				select {
				case <-release[i]:
				case <-ctx.Done():
					return
				}
				if i == 0 {
					_, _ = io.WriteString(peer, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				echoConn(peer, r, request)
			})
			c, err := NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			type completion struct {
				caller int
				err    error
			}
			done := make(chan completion, 2)
			for i, address := range []string{"dst.example:443", tc.address} {
				go func(i int, address string) {
					conn, err := c.DialContext(ctx, "tcp", address)
					if conn != nil {
						_ = conn.Close()
					}
					done <- completion{i, err}
				}(i, address)
				select {
				case <-started[i]:
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
			close(release[0])
			if got := <-done; got.caller != tc.want || !errors.Is(got.err, base.ERR_TUNNEL_CONNECTION_FAILED) {
				t.Fatalf("first job returned %+v, want 502 on call %d", got, tc.want)
			}
			close(release[1])
			if got := <-done; got.caller != 1-tc.want || got.err != nil {
				t.Fatalf("second job returned %+v", got)
			}
		})
	}
}

func TestSlowTCPConnectBackup(t *testing.T) {
	cfg := sampleConfig()
	var calls atomic.Int32
	canceled := make(chan struct{})
	cfg.Dialer = testutil.DialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		if calls.Add(1) == 1 {
			<-ctx.Done()
			close(canceled)
			return nil, ctx.Err()
		}
		return pipeProxy(echoConn).DialContext(ctx, network, address)
	})
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	before := time.Now()
	conn, err := c.DialContext(ctx, "tcp", "dst.example:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if elapsed := time.Since(before); elapsed < 240*time.Millisecond || calls.Load() != 2 {
		t.Fatalf("%d dials in %v", calls.Load(), elapsed)
	}
	_ = c.Close()
	select {
	case <-canceled:
	default:
		t.Fatal("first job outlived Close")
	}
}

func TestStreamAndPartitionTimeoutConfig(t *testing.T) {
	for _, d := range []time.Duration{-2147483649 * time.Second, -time.Second, -1, 0, time.Nanosecond, time.Second, 1500 * time.Millisecond, 2147483647 * time.Second, 2147483648 * time.Second} {
		for _, field := range []string{"idle-timeout", "tunnel-timeout"} {
			cfg := sampleConfig()
			if field == "idle-timeout" {
				cfg.IdleTimeout = d
			} else {
				cfg.TunnelTimeout = d
			}
			c, err := NewClient(cfg)
			if err == nil {
				_ = c.Close()
			}
			ok := d == 0 || d == time.Second || d == 2147483647*time.Second
			if ok != (err == nil) || err != nil && !strings.Contains(err.Error(), field) {
				t.Fatalf("%s=%v: %v", field, d, err)
			}
		}
	}
}

func TestSingleProxyLifetime(t *testing.T) {
	cfg := sampleConfig()
	cfg.IdleTimeout, cfg.TunnelTimeout = time.Second, 2*time.Second
	cfg.Dialer = pipeProxy(echoConn)
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := c.DialContext(ctx, "tcp", "dst:8080")
	if err != nil {
		t.Fatal(err)
	}
	first := c.proxy
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	var b [4]byte
	if _, err := io.ReadFull(conn, b[:]); err != nil || string(b[:]) != "ping" {
		t.Fatal(b, err)
	}
	if conn.RemoteAddr().Network() != "tcp" || conn.RemoteAddr().String() != "origin.example:8443" {
		t.Fatal(conn.RemoteAddr())
	}
	_ = conn.Close()
	_ = conn.Close()
	// Closing the last stream no longer arms an instance disposal timer.
	time.Sleep(1100 * time.Millisecond)
	next, err := c.DialContext(ctx, "tcp6", "dst:8080")
	if err != nil {
		t.Fatal(err)
	}
	if first != c.proxy {
		t.Fatal("closing the last stream reset the proxy")
	}
	_ = c.Close()
	if _, err = next.Write([]byte("x")); err == nil {
		t.Fatal("live tunnel after shutdown")
	}
	_ = next.Close()
}

type delayedCloseConn struct {
	net.Conn
	started chan struct{}
	release chan struct{}
}

func (c *delayedCloseConn) Close() error {
	close(c.started)
	<-c.release
	return c.Conn.Close()
}

func TestBlockedTransportClose(t *testing.T) {
	cfg := sampleConfig()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	first := &delayedCloseConn{started: make(chan struct{}), release: make(chan struct{})}
	dial := pipeProxy(echoConn)
	var once sync.Once
	cfg.Dialer = testutil.DialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		once.Do(func() {
			first.Conn = conn
			conn = first
		})
		return conn, err
	})
	client, err := NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	defer close(first.release)
	conn, err := client.DialContext(ctx, "tcp", "first.example:443")
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- conn.Close() }()
	select {
	case <-first.started:
	case <-ctx.Done():
		t.Fatal("underlying Close was never called")
	}
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("tunnel Close waited for the host")
	}
	// A second tunnel on this same client must keep progressing even
	// though the first host still owns its outstanding Read and Close.
	echo := make(chan error, 1)
	go func() {
		second, err := client.DialContext(ctx, "tcp", "second.example:443")
		if err == nil {
			defer second.Close()
			_, err = second.Write([]byte("ok"))
			if err == nil {
				var b [2]byte
				_, err = io.ReadFull(second, b[:])
				if err == nil && string(b[:]) != "ok" {
					err = fmt.Errorf("echo %q", b)
				}
			}
		}
		echo <- err
	}()
	select {
	case err := <-echo:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("blocked Close stalled a different tunnel")
	}
}

func TestCloseCancelsPending(t *testing.T) {
	for _, where := range []string{"resolve", "ech-https", "ech-quic", "dial", "quic", "connect", "tls"} {
		t.Run(where, func(t *testing.T) {
			cfg := sampleConfig()
			started := make(chan struct{})
			switch where {
			case "resolve":
				cfg.Resolve = func(ctx context.Context, _ string) (netip.Addr, error) {
					close(started)
					<-ctx.Done()
					return netip.Addr{}, ctx.Err()
				}
			case "ech-https", "ech-quic":
				cfg.Protocol = strings.TrimPrefix(where, "ech-")
				var once sync.Once
				cfg.ResolveECH = func(ctx context.Context, name string) ([]byte, error) {
					once.Do(func() { close(started) })
					<-ctx.Done()
					return nil, ctx.Err()
				}
			case "dial", "quic":
				if where == "quic" {
					cfg.Protocol = "quic"
				}
				cfg.Dialer = testutil.DialFunc(func(ctx context.Context, _, _ string) (net.Conn, error) {
					close(started)
					<-ctx.Done()
					return nil, ctx.Err()
				})
			case "connect":
				cfg.Dialer = pipeProxy(func(_ net.Conn, r *bufio.Reader, _ string) { close(started); _, _ = r.ReadByte() })
			case "tls":
				cfg.Protocol = "https"
				cfg.Dialer = testutil.DialFunc(func(_ context.Context, _, _ string) (net.Conn, error) {
					a, b := net.Pipe()
					go func() {
						defer b.Close()
						var first [5]byte
						_, _ = io.ReadFull(b, first[:])
						close(started)
						_, _ = io.Copy(io.Discard, b)
					}()
					return a, nil
				})
			}
			c, err := NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			go func() { _, err := c.DialContext(ctx, "tcp", "target.invalid:443"); result <- err }()
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("operation did not start")
			}
			var wg sync.WaitGroup
			for i := 0; i < 12; i++ {
				wg.Add(1)
				go func() { defer wg.Done(); _ = c.Close() }()
			}
			select {
			case err := <-result:
				if !errors.Is(err, net.ErrClosed) {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("Close did not cancel DialContext")
			}
			wg.Wait()
		})
	}
}

func TestECHResolutionBeforeDial(t *testing.T) {
	noRecord := errors.New("no HTTPS record")
	for _, proto := range []string{"https", "quic"} {
		for _, name := range []string{"", "private.example"} {
			t.Run(proto+"/"+name, func(t *testing.T) {
				cfg := sampleConfig()
				cfg.Protocol, cfg.ServerName = proto, name
				want := name
				if want == "" {
					want = cfg.Server
				}
				var queries, dials atomic.Int32
				cfg.ResolveECH = func(ctx context.Context, host string) ([]byte, error) {
					queries.Add(1)
					if host != want {
						t.Errorf("queried %q, want %q", host, want)
					}
					if name == "" {
						return nil, nil
					}
					return nil, noRecord
				}
				cfg.Dialer = testutil.DialFunc(func(context.Context, string, string) (net.Conn, error) {
					dials.Add(1)
					return nil, testutil.ErrUnexpectedNetwork
				})
				client, err := NewClient(cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				if queries.Load() != 0 {
					t.Fatal("resolved ECH at construction")
				}
				_, err = client.DialContext(context.Background(), "tcp", "target.example:443")
				wantErr := noRecord
				if name == "" {
					wantErr = base.ERR_STRICT_ECH_REQUIRED
				}
				if !errors.Is(err, wantErr) || queries.Load() == 0 || dials.Load() != 0 {
					t.Fatalf("queries=%d, dials=%d, error=%v", queries.Load(), dials.Load(), err)
				}
			})
		}
	}
}

func TestProxyNameResolutionBeforeDial(t *testing.T) {
	for _, proto := range []string{"http", "https", "quic"} {
		for _, name := range []string{"", "proxy.example", "127.0.0.1"} {
			t.Run(proto+"/"+name, func(t *testing.T) {
				cfg := sampleConfig()
				cfg.Protocol = proto
				cfg.Server = "2001:db8::1"
				cfg.ServerName = name
				var lookups, dials atomic.Int32
				cfg.Resolve = func(ctx context.Context, host string) (netip.Addr, error) {
					lookups.Add(1)
					if host != cfg.Server {
						return netip.Addr{}, fmt.Errorf("incorrect resolution of %s", host)
					}
					return netip.MustParseAddr(host), nil
				}
				cfg.Dialer = testutil.DialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
					dials.Add(1)
					if (network == "udp") != (proto == "quic") || address != "[2001:db8::1]:8443" {
						return nil, fmt.Errorf("unexpected socket %s %s", network, address)
					}
					return nil, testutil.ErrUnexpectedNetwork
				})
				client, err := NewClient(cfg)
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				_, err = client.DialContext(context.Background(), "tcp", "host.test:80")
				if proto == "quic" && name == "" {
					if !errors.Is(err, base.ERR_NAME_NOT_RESOLVED) || lookups.Load() != 0 || dials.Load() != 0 {
						t.Fatalf("invalid origin: %v, %d resolutions, %d dials", err, lookups.Load(), dials.Load())
					}
				} else if !errors.Is(err, testutil.ErrUnexpectedNetwork) || lookups.Load() < 1 || lookups.Load() != dials.Load() {
					t.Fatalf("valid origin: %v, %d resolutions, %d dials", err, lookups.Load(), dials.Load())
				}
			})
		}
	}
}

func TestPaddingNegotiation(t *testing.T) {
	for _, reply := range []string{"padding-type-reply: 1", "Padding: legacy"} {
		cfg := sampleConfig()
		cfg.Dialer = pipeProxy(func(s net.Conn, r *bufio.Reader, req string) {
			_, _ = io.WriteString(s, "HTTP/1.1 200 OK\r\n"+reply+"\r\n\r\n")
			for i := 0; i < 10; i++ {
				data := make([]byte, 44)
				if i < 8 {
					var hdr [3]byte
					if _, err := io.ReadFull(r, hdr[:]); err != nil {
						t.Error(err)
						return
					}
					if hdr[0] != 0 || hdr[1] != 44 || hdr[2] < 211 {
						t.Error(hdr)
						return
					}
					payload := make([]byte, 44+int(hdr[2]))
					if _, err := io.ReadFull(r, payload); err != nil {
						t.Error(err)
						return
					}
					if !bytes.Equal(payload[44:], make([]byte, hdr[2])) {
						t.Error("nonzero padding")
						return
					}
					copy(data, payload)
				} else if _, err := io.ReadFull(r, data); err != nil {
					t.Error(err)
					return
				}
				if !bytes.Equal(data, bytes.Repeat([]byte{byte(i)}, 44)) {
					t.Error("wrong request payload")
					return
				}
				// Leave each padding tail for the next read. A net.Pipe
				// write blocks until the entire slice has been consumed.
				if i > 0 && i <= 8 {
					_, _ = s.Write([]byte{0xaa, 0xbb})
				}
				if i < 8 {
					_, _ = s.Write([]byte{0, 44, 2})
				}
				_, _ = s.Write(data)
			}
		})
		c, err := NewClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, err := c.DialContext(ctx, "tcp", "target.invalid:80")
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		for i := 0; i < 10; i++ {
			msg := bytes.Repeat([]byte{byte(i)}, 44)
			if _, err := conn.Write(msg); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 44)
			if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(msg, got) {
				t.Fatal(err)
			}
		}
		_ = conn.Close()
		_ = c.Close()
	}
}
