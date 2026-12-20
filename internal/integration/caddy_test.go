package integration_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

// TestCaddyForwardProxy uses the release of klzgrad/forwardproxy recommended
// by the upstream README. The process is optional and only exists in tests.
// It can bind only to loopback and can access only this test's TCP target.
func TestCaddyForwardProxy(t *testing.T) {
	binaryPath := os.Getenv("NAIVE_CADDY")
	if binaryPath == "" {
		t.Skip("set NAIVE_CADDY to a Caddy binary with the Naive forwardproxy plugin")
	}
	duration := 40 * time.Second
	if os.Getenv("NAIVE_RELAY_PROBES") != "" {
		// An out-of-process probe can keep its first target connected while
		// establishing 63 additional proxy sessions. The probe has a 5m limit.
		duration = 6 * time.Minute
	}
	target := startTargetWithTimeout(t, duration)
	targetAddr := target.listener.Addr().String()
	dir := t.TempDir()
	certConfig := "[req]\ndistinguished_name = dn\nx509_extensions = extensions\n[dn]\n[extensions]\nsubjectAltName=DNS:proxy.example\nbasicConstraints=critical,CA:TRUE\n"
	if err := os.WriteFile(filepath.Join(dir, "cert.cnf"), []byte(certConfig), 0600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command("openssl", "req", "-x509", "-newkey", "rsa:2048", "-sha256", "-days", "2", "-nodes",
		"-keyout", "key.pem", "-out", "root.pem", "-subj", "/CN=proxy.example", "-config", "cert.cnf")
	command.Dir = dir
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("openssl: %v %s", err, out)
	}
	roots, err := os.ReadFile(filepath.Join(dir, "root.pem"))
	if err != nil {
		t.Fatal(err)
	}
	// Return a real Brotli-compressed document from the pinned test fixtures.
	fixture, err := os.ReadFile("../net/filter/testdata/brotli.bin")
	if err != nil {
		t.Fatal(err)
	}
	index := fixture[4 : 4+binary.LittleEndian.Uint32(fixture)]
	if err := os.Mkdir(filepath.Join(dir, "www"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "www", "index.html"), index, 0600); err != nil {
		t.Fatal(err)
	}
	port := testutil.StartCaddy(t, binaryPath, dir, func(port int) string {
		return fmt.Sprintf(`{
 admin off
 persist_config off
 auto_https off
}
https://:%d {
 bind 127.0.0.1
 tls root.pem key.pem
 log {
  output file access.log
  format json
 }
 route {
  forward_proxy {
   basic_auth demo pass
   basic_auth second password
   hide_ip
   hide_via
   probe_resistance
   ports %d
   acl {
    allow 127.0.0.1/32
    deny all
   }
  }
  header / Content-Encoding br
  root * www
  file_server
 }
}
`, port, target.listener.Addr().(*net.TCPAddr).Port)
	})
	proxyAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for _, proto := range []string{"https", "quic"} {
		t.Run(proto, func(t *testing.T) {
			network := "tcp"
			if proto == "quic" {
				network = "udp"
			}
			var calls, lookups atomic.Int32
			cfg := proxyConfig(proto)
			cfg.Port, cfg.RootCAs = port, roots
			cfg.InsecureConcurrency = 2
			cfg.ExtraHeaders = "X-Test: caddy"
			cfg.Resolve = func(_ context.Context, name string) (netip.Addr, error) {
				if name != "origin.example" {
					return netip.Addr{}, testutil.ErrUnexpectedNetwork
				}
				lookups.Add(1)
				return netip.MustParseAddr("127.0.0.1"), nil
			}
			cfg.Dialer = testutil.DialFunc(func(ctx context.Context, n, a string) (net.Conn, error) {
				if n != network || a != proxyAddr {
					return nil, fmt.Errorf("unexpected dial %s %s", n, a)
				}
				calls.Add(1)
				return (&net.Dialer{}).DialContext(ctx, n, a)
			})
			client, err := naiveproxy.NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			before, established := target.received.Load(), target.connections.Load()
			const streams = 8
			want := exerciseRelay(t, client, targetAddr, streams, true)
			if got := target.received.Load() - before; got != want || want == 0 {
				t.Fatalf("target received %d payload bytes, want %d", got, want)
			}
			if got := target.connections.Load() - established; got != streams {
				t.Fatalf("target connections %d", got)
			}
			if calls.Load() != 2 || lookups.Load() != 2 {
				t.Fatalf("calls %d, lookups %d", calls.Load(), lookups.Load())
			}
			t.Logf("%d connections, %d TCP streams and %d verified bytes in each direction", calls.Load(), streams, want)
			// Keep the original sessions live while independently opening
			// another client with a different identity on the same proxy.
			otherConfig := cfg
			otherConfig.Username, otherConfig.Password = "second", "password"
			other, err := naiveproxy.NewClient(otherConfig)
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			survivor, err := client.DialContext(ctx, "tcp", targetAddr)
			if err != nil {
				t.Fatal(err)
			}
			defer survivor.Close()
			if n, err := exerciseTunnel(ctx, other, targetAddr, 7, []int{10, 202, 65539}, true); err != nil || n != 65751 {
				t.Fatalf("second identity: %d %v", n, err)
			}
			_ = other.Close()
			if calls.Load() != 3 {
				t.Errorf("expected two original transports and one independent transport, got %d", calls.Load())
			}
			valid := cfg
			cfg.Password = "wrong"
			bad, err := naiveproxy.NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer bad.Close()
			if c, err := bad.DialContext(ctx, "tcp", targetAddr); err == nil {
				defer c.Close()
				_, _ = io.WriteString(c, "forbidden")
				t.Fatal("proxy accepted wrong credentials")
			} else if !errors.Is(err, base.ERR_TUNNEL_CONNECTION_FAILED) && !errors.Is(err, base.ERR_PROXY_AUTH_REQUESTED) {
				t.Errorf("unexpected proxy rejection: %v", err)
			}
			_ = bad.Close()
			untrusted := cfg
			untrusted.Password = "pass"
			untrusted.RootCAs = nil
			noRoots, err := naiveproxy.NewClient(untrusted)
			if err != nil {
				t.Fatal(err)
			}
			if unexpected, err := noRoots.DialContext(ctx, "tcp", targetAddr); err == nil {
				_ = unexpected.Close()
				t.Error("client used another proxy's trust store")
			} else if proto == "https" && (!errors.Is(err, base.ERR_PROXY_CERTIFICATE_INVALID) || !errors.Is(err, base.ERR_CERT_AUTHORITY_INVALID)) {
				t.Errorf("untrusted HTTPS proxy: %v", err)
			}
			_ = noRoots.Close()
			mismatch := cfg
			mismatch.Password = "pass"
			mismatch.ServerName = "mismatch.example"
			wrongName, err := naiveproxy.NewClient(mismatch)
			if err != nil {
				t.Fatal(err)
			}
			if unexpected, err := wrongName.DialContext(ctx, "tcp", targetAddr); err == nil {
				_ = unexpected.Close()
				t.Error("client ignored a mismatched proxy name")
			}
			_ = wrongName.Close()
			deadline, _ := ctx.Deadline()
			_ = survivor.SetDeadline(deadline)
			if _, err := survivor.Write([]byte{0x45}); err != nil {
				t.Fatal(err)
			}
			var reply [1]byte
			if _, err := io.ReadFull(survivor, reply[:]); err != nil || reply[0] != 0x45^0xb7 {
				t.Fatalf("other clients affected the first tunnel: %v %v", reply, err)
			}
			_ = client.Close()
			if _, err := survivor.Write([]byte{0x72}); err == nil {
				t.Fatal("tunnel survived closing its owner")
			}
			t.Run("rotation", func(t *testing.T) {
				exerciseRotation(t, valid, targetAddr)
			})
			if proto == "quic" {
				t.Run("port-migration", func(t *testing.T) {
					exercisePortMigration(t, valid, target)
				})
			}
			t.Run("reconnect", func(t *testing.T) {
				exerciseReconnect(t, valid, targetAddr)
			})
		})
	}
	// Optional: run standalone measurement probes in separate processes.
	// This deliberately sits outside timings for the Go integration test.
	for _, probe := range filepath.SplitList(os.Getenv("NAIVE_RELAY_PROBES")) {
		for _, proto := range []string{"https", "quic"} {
			t.Run(filepath.Base(probe)+"-"+proto, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 330*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, probe, proto, strconv.Itoa(port), targetAddr, filepath.Join(dir, "root.pem"))
				cmd.Env = append(os.Environ(), "GOMAXPROCS=4")
				output, err := cmd.CombinedOutput()
				t.Logf("%s", output)
				if err != nil {
					t.Fatal(err)
				}
			})
		}
	}
	access, err := os.ReadFile(filepath.Join(dir, "access.log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, proto := range []string{"HTTP/2.0", "HTTP/3.0"} {
		var lines []string
		for _, line := range bytes.Split(access, []byte{'\n'}) {
			if bytes.Contains(line, []byte(proto)) {
				lines = append(lines, string(line))
			}
		}
		logs := strings.Join(lines, "\n")
		for _, key := range []string{"GET", "/site.css", "/scripts/site.js", "CONNECT", "X-Test"} {
			if !strings.Contains(logs, key) {
				t.Errorf("%s: missing %q from access log (%d lines)", proto, key, len(lines))
			}
		}
	}
}

type dropWritesConn struct {
	net.Conn
	drop *atomic.Bool
}

func (c dropWritesConn) Write(p []byte) (int, error) {
	if c.drop.Load() {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

// Lose every datagram sent from the first port after a successful CONNECT.
// Retransmission on a validated path must preserve the original TCP stream.
func exercisePortMigration(t *testing.T, cfg naiveproxy.Config, target *targetServer) {
	t.Helper()
	var drop atomic.Bool
	var dials, resolutions atomic.Int32
	dialer, resolve := cfg.Dialer, cfg.Resolve
	cfg.InsecureConcurrency = 1
	cfg.Resolve = func(ctx context.Context, host string) (netip.Addr, error) {
		resolutions.Add(1)
		return resolve(ctx, host)
	}
	cfg.Dialer = testutil.DialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		n := dials.Add(1)
		c, err := dialer.DialContext(ctx, network, address)
		if n == 1 && err == nil {
			return dropWritesConn{c, &drop}, nil
		}
		return c, err
	})
	client, err := naiveproxy.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	before := target.connections.Load()
	c, err := client.DialContext(ctx, "tcp", target.listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	first := c.LocalAddr().String()
	for i, b := range []byte{0x55, 0x66, 0x77} {
		if i == 1 {
			drop.Store(true)
		}
		if _, err := c.Write([]byte{b}); err != nil {
			t.Fatal(err)
		}
		var reply [1]byte
		if _, err := io.ReadFull(c, reply[:]); err != nil || reply[0] != b^0xb7 {
			t.Fatalf("round %d: %x, %v, dials %d", i, reply, err, dials.Load())
		}
	}
	last := c.LocalAddr().String()
	streams := target.connections.Load() - before
	if first == last || dials.Load() != 2 || resolutions.Load() != 1 || streams != 1 {
		t.Fatalf("local %s to %s: %d dials, %d resolutions, %d streams", first, last, dials.Load(), resolutions.Load(), streams)
	}
	t.Logf("recovered %s to %s on one CONNECT", first, last)
}

// Break a real host transport after proxy traffic has flowed. A replacement
// on the same Client must resolve and dial the proxy again, then multiplex
// additional requests on the new session. Never replay the old TCP stream.
func exerciseReconnect(t *testing.T, cfg naiveproxy.Config, destination string) {
	t.Helper()
	var dials, resolutions atomic.Int32
	raw := make(chan net.Conn, 1)
	dialer, resolve := cfg.Dialer, cfg.Resolve
	cfg.InsecureConcurrency = 1
	cfg.Dialer = testutil.DialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := dialer.DialContext(ctx, network, address)
		if err == nil && dials.Add(1) == 1 {
			raw <- c
		}
		return c, err
	})
	cfg.Resolve = func(ctx context.Context, host string) (netip.Addr, error) {
		resolutions.Add(1)
		return resolve(ctx, host)
	}
	client, err := naiveproxy.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	old, err := client.DialContext(ctx, "tcp", destination)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	deadline, _ := ctx.Deadline()
	if err = old.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if _, err = old.Write([]byte{0x42}); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	if _, err = io.ReadFull(old, buf[:]); err != nil || buf[0] != 0x42^0xb7 {
		t.Fatalf("first stream %x: %v", buf, err)
	}
	if err = (<-raw).Close(); err != nil {
		t.Fatal(err)
	}
	if n, err := old.Read(buf[:]); n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("old tunnel survived transport loss: n=%d error=%v", n, err)
	}
	if dials.Load() != 1 {
		t.Fatalf("replayed original TCP stream after failure, dials=%d", dials.Load())
	}
	const size = 65537
	if n, err := exerciseTunnel(ctx, client, destination, 8, []int{size}, true); n != size || err != nil {
		t.Fatalf("reconnect: %d bytes, error %v", n, err)
	}
	count := dials.Load()
	// TCP may race the asynchronous preamble and the CONNECT, but only
	// the first negotiated HTTP/2 session wins. QUIC joins one attempt.
	if count < 2 || count > 3 || (cfg.Protocol == "quic" && count != 2) {
		t.Fatalf("unexpected dial count %d", count)
	}
	if got := exerciseRelay(t, client, destination, 8, true); got == 0 {
		t.Fatal("no data after reconnect")
	}
	if dials.Load() != count || resolutions.Load() != count {
		t.Fatalf("failed to reuse replacement session: dials=%d resolutions=%d, want %d", dials.Load(), resolutions.Load(), count)
	}
}

// Expiry changes the next partition selection without terminating an
// accepted CONNECT. A second request on the new partition must reuse it.
func exerciseRotation(t *testing.T, cfg naiveproxy.Config, destination string) {
	t.Helper()
	var calls atomic.Int32
	dialer := cfg.Dialer
	cfg.InsecureConcurrency = 1
	cfg.TunnelTimeout = time.Second
	cfg.IdleTimeout = 10 * time.Second
	cfg.Dialer = testutil.DialFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		calls.Add(1)
		return dialer.DialContext(ctx, network, address)
	})
	client, err := naiveproxy.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	open := func() net.Conn {
		t.Helper()
		c, err := client.DialContext(ctx, "tcp", destination)
		if err != nil {
			t.Fatal(err)
		}
		if err = c.SetDeadline(deadline); err != nil {
			_ = c.Close()
			t.Fatal(err)
		}
		return c
	}
	check := func(c net.Conn, b byte) {
		t.Helper()
		if _, err := c.Write([]byte{b}); err != nil {
			t.Fatal(err)
		}
		var buf [1]byte
		if _, err := io.ReadFull(c, buf[:]); err != nil || buf[0] != b^0xb7 {
			t.Fatalf("stream %x: %x, %v", b, buf, err)
		}
	}
	old := open()
	defer old.Close()
	check(old, 1)
	if calls.Load() != 1 {
		t.Fatalf("initial dials %d", calls.Load())
	}
	timer := time.NewTimer(cfg.TunnelTimeout)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	replacement := open()
	defer replacement.Close()
	check(replacement, 2)
	check(old, 3)
	if calls.Load() != 2 {
		t.Fatalf("dials after expiry %d", calls.Load())
	}
	reused := open()
	defer reused.Close()
	check(reused, 4)
	if calls.Load() != 2 {
		t.Fatalf("new partition was not reused, dials %d", calls.Load())
	}
	_ = old.Close()
	check(replacement, 5)
}
