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
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

func testSSLParams(c *Client) socket.SSLSocketParams {
	return socket.SSLSocketParams{
		NetworkAnonymizationKey: base.CreateTransient(),
		HostAndPort:             c.settings.ProxyChain.Last().HostPortPair(),
		SSLConfig:               ssl.SocketConfig{DisableCertVerificationNetworkFetches: true, ALPNProtos: []string{"h2", "http/1.1"}, ApplicationSettings: map[string][]byte{"h2": {}}},
	}
}

type testSSLStream struct {
	ssl.ClientSocket
	runner *chromium.SingleThreadTaskRunner
}

func (c *testSSLStream) Read(b []byte) (int, error) {
	return testutil.Await(c.runner, func(done func(int, error)) (int, error) { return c.ReadAsync(b, done) })
}
func (c *testSSLStream) Write(b []byte) (int, error) {
	return testutil.Await(c.runner, func(done func(int, error)) (int, error) { return c.WriteAsync(b, done) })
}
func (c *testSSLStream) CloseWrite() error {
	_, err := testutil.Await(c.runner, func(done func(int, error)) (int, error) { return 0, c.CloseWriteAsync(done) })
	return err
}
func (c *testSSLStream) Close() error {
	c.runner.Call(func() { _ = c.ClientSocket.Close() })
	return nil
}

func testSSLConnect(t *testing.T, ctx context.Context, c *Client) (*testSSLStream, error) {
	t.Helper()
	client := ssl.NewClientContext(ssl.NewNaiveConfigService(), c.verifier, ssl.NewClientSessionCache())
	client.Runner = testutil.NewTaskRunner()
	t.Cleanup(client.Runner.Close)
	factory := c.networkSessionContext().ClientSocketFactory
	conn, rv := testutil.Await(client.Runner, func(done func(ssl.ClientSocket, error)) (ssl.ClientSocket, error) {
		job := factory.NewSSLConnectJob(ctx, client, testSSLParams(c))
		result := func(rv error) (ssl.ClientSocket, error) {
			defer job.Close()
			if rv != nil {
				return nil, rv
			}
			return job.PassSocket().(ssl.ClientSocket), nil
		}
		job.Delegate = func(rv error) { done(result(rv)) }
		rv := job.Connect()
		if rv == base.ERR_IO_PENDING {
			return nil, rv
		}
		return result(rv)
	})
	if rv != nil {
		client.Runner.Close()
		return nil, rv
	}
	return &testSSLStream{ClientSocket: conn, runner: client.Runner}, nil
}

// Return the scripted TLS response only after receiving ClientHello.
type handshakeConn struct {
	net.Conn
	response       *bytes.Reader
	readErr        error
	onClose        func()
	hellos, closes int
}

func (c *handshakeConn) RemoteAddr() net.Addr             { return nil }
func (c *handshakeConn) SetDeadline(time.Time) error      { return nil }
func (c *handshakeConn) SetWriteDeadline(time.Time) error { return nil }
func (c *handshakeConn) Read(p []byte) (int, error) {
	if c.hellos != 1 {
		return 0, testutil.ErrUnexpectedNetwork
	}
	if c.readErr != nil {
		return 0, c.readErr
	}
	return c.response.Read(p)
}
func (c *handshakeConn) Write(p []byte) (int, error) {
	if len(p) > 5 && p[0] == 22 && p[5] == 1 {
		c.hellos++
	}
	return len(p), nil
}

// The in-memory transport accepts ClientHello synchronously. Real
// transports may still be writing it when their first read starts.
func (c *handshakeConn) WriteAsync(p []byte, _ func(int, error)) (int, error) {
	return c.Write(p)
}

func (c *handshakeConn) Close() error {
	c.closes++
	if c.onClose != nil {
		c.onClose()
	}
	return nil
}

func TestHTTPSHandshakeRestart(t *testing.T) {
	alert := func(code byte) []byte { return []byte{21, 3, 3, 0, 2, 2, code} }
	serverHello := func(version byte, marker string) []byte {
		msg := append([]byte{2, 0, 0, 38, 3, version}, make([]byte, 32)...)
		copy(msg[30:], marker)
		msg = append(msg, 0, 0xc0, 0x2b, 0)
		return append([]byte{22, 3, 3, 0, byte(len(msg))}, msg...)
	}
	for _, tc := range []struct {
		name        string
		response    []byte
		readErr     error
		attempts    int
		want, cause error
	}{
		{"EOF", nil, nil, 2, base.ERR_CONNECTION_CLOSED, io.ErrUnexpectedEOF},
		{"close_notify", []byte{21, 3, 3, 0, 2, 1, 0}, nil, 2, base.ERR_SSL_PROTOCOL_ERROR, io.ErrUnexpectedEOF},
		{"truncated", []byte{22, 3, 3}, nil, 2, base.ERR_CONNECTION_CLOSED, io.ErrUnexpectedEOF},
		{"reset", nil, &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}, 2, base.ERR_CONNECTION_RESET, syscall.ECONNRESET},
		{"bad_record", []byte{23, 3, 3, 0, 0}, nil, 2, base.ERR_SSL_PROTOCOL_ERROR, nil},
		{"unexpected_message", alert(10), nil, 2, base.ERR_SSL_PROTOCOL_ERROR, nil},
		{"handshake_failure", alert(40), nil, 2, base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH, bssl.SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO},
		{"late_handshake_failure", append(serverHello(3, ""), alert(40)...), nil, 2, base.ERR_SSL_PROTOCOL_ERROR, nil},
		{"illegal_parameter", alert(47), nil, 2, base.ERR_SSL_PROTOCOL_ERROR, nil},
		{"access_denied", alert(49), nil, 2, base.ERR_SSL_PROTOCOL_ERROR, nil},
		{"decode_error", alert(50), nil, 2, base.ERR_SSL_PROTOCOL_ERROR, nil},
		{"protocol_version", alert(70), nil, 2, base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH, nil},
		{"insufficient_security", alert(71), nil, 2, base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH, nil},
		{"internal_error", alert(80), nil, 2, base.ERR_SSL_PROTOCOL_ERROR, nil},
		{"no_application_protocol", alert(120), nil, 2, base.ERR_SSL_PROTOCOL_ERROR, nil},
		{"unsupported_version", serverHello(2, ""), nil, 2, base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH, bssl.SSL_R_UNSUPPORTED_PROTOCOL},
		{"downgrade", serverHello(3, "DOWNGRD\x01"), nil, 1, base.ERR_TLS13_DOWNGRADE_DETECTED, bssl.SSL_R_TLS13_DOWNGRADE},
		{"bad_mac", alert(20), nil, 1, base.ERR_SSL_BAD_RECORD_MAC_ALERT, nil},
		{"decompression_failure", alert(30), nil, 1, base.ERR_SSL_DECOMPRESSION_FAILURE_ALERT, nil},
		{"bad_certificate", alert(42), nil, 1, base.ERR_BAD_SSL_CLIENT_AUTH_CERT, nil},
		{"unsupported_certificate", alert(43), nil, 1, base.ERR_BAD_SSL_CLIENT_AUTH_CERT, nil},
		{"certificate_revoked", alert(44), nil, 1, base.ERR_BAD_SSL_CLIENT_AUTH_CERT, nil},
		{"certificate_expired", alert(45), nil, 1, base.ERR_BAD_SSL_CLIENT_AUTH_CERT, nil},
		{"unknown_certificate", alert(46), nil, 1, base.ERR_BAD_SSL_CLIENT_AUTH_CERT, nil},
		{"unknown_ca", alert(48), nil, 1, base.ERR_BAD_SSL_CLIENT_AUTH_CERT, nil},
		{"decrypt_error", alert(51), nil, 1, base.ERR_SSL_DECRYPT_ERROR_ALERT, nil},
		{"unrecognized_name", alert(112), nil, 1, base.ERR_SSL_UNRECOGNIZED_NAME_ALERT, nil},
		{"certificate_required", alert(116), nil, 1, base.ERR_BAD_SSL_CLIENT_AUTH_CERT, nil},
		{"timeout", nil, context.DeadlineExceeded, 1, base.ERR_TIMED_OUT, context.DeadlineExceeded},
		{"host_error", nil, testutil.ErrUnexpectedNetwork, 1, testutil.ErrUnexpectedNetwork, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			deadline, _ := ctx.Deadline()
			cfg := sampleConfig()
			cfg.Protocol = "https"
			var sockets []*handshakeConn
			var resolves int
			addrs := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}
			cfg.Resolve = func(ctx context.Context, host string) (netip.Addr, error) {
				if d, ok := ctx.Deadline(); !ok || d.After(deadline) || host != cfg.Server || resolves >= len(addrs) {
					return netip.Addr{}, testutil.ErrUnexpectedNetwork
				}
				if resolves != 0 && (len(sockets) != 1 || sockets[0].closes != 1) {
					t.Fatal("first socket left open during restart")
				}
				resolves++
				return addrs[resolves-1], nil
			}
			cfg.Dialer = testutil.DialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
				if d, ok := ctx.Deadline(); !ok || d.After(deadline) || network != "tcp" || resolves != len(sockets)+1 ||
					addr != netip.AddrPortFrom(addrs[len(sockets)], uint16(cfg.Port)).String() {
					return nil, testutil.ErrUnexpectedNetwork
				}
				s := &handshakeConn{response: bytes.NewReader(tc.response), readErr: tc.readErr}
				sockets = append(sockets, s)
				return s, nil
			})
			c, err := NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			conn, err := testSSLConnect(t, ctx, c)
			if conn != nil || !errors.Is(err, tc.want) || tc.cause != nil && !errors.Is(err, tc.cause) {
				t.Fatalf("handshake returned %v, want %v wrapping %v", err, tc.want, tc.cause)
			}
			if resolves != tc.attempts || len(sockets) != tc.attempts {
				t.Fatalf("resolved %d, dialed %d, want %d", resolves, len(sockets), tc.attempts)
			}
			for _, s := range sockets {
				if s.hellos != 1 || s.closes != 1 {
					t.Fatalf("ClientHello count %d, close count %d", s.hellos, s.closes)
				}
			}
		})
	}
}

func TestHTTPSHandshakeRestartScope(t *testing.T) {
	for _, tc := range []struct {
		name            string
		resolves, dials int
		want            error
	}{
		{"cancel_before_resolve", 0, 0, context.Canceled},
		{"resolve_failure", 1, 0, syscall.ECONNRESET},
		{"dial_failure", 1, 1, syscall.ECONNRESET},
		{"cancel_after_close", 1, 1, context.Canceled},
		{"second_dial_failure", 2, 2, syscall.ECONNREFUSED},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.name == "cancel_before_resolve" {
				cancel()
			}
			var resolves, dials int
			cfg := sampleConfig()
			cfg.Protocol = "https"
			cfg.Resolve = func(context.Context, string) (netip.Addr, error) {
				resolves++
				if tc.name == "resolve_failure" {
					return netip.Addr{}, syscall.ECONNRESET
				}
				return netip.MustParseAddr("192.0.2.1"), nil
			}
			cfg.Dialer = testutil.DialFunc(func(context.Context, string, string) (net.Conn, error) {
				dials++
				if tc.name == "dial_failure" {
					return nil, syscall.ECONNRESET
				}
				if dials > 1 {
					return nil, syscall.ECONNREFUSED
				}
				s := &handshakeConn{readErr: io.EOF}
				if tc.name == "cancel_after_close" {
					s.onClose = cancel
				}
				return s, nil
			})
			c, err := NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_, err = testSSLConnect(t, ctx, c)
			if !errors.Is(err, tc.want) || resolves != tc.resolves || dials != tc.dials {
				t.Fatalf("got %v, resolved %d, dialed %d", err, resolves, dials)
			}
		})
	}
}

// Exercise a single SSLConnectJob. Calling Client.DialContext would also
// start the independent TLS job for the Naive preamble.
func TestHTTPSHandshakeRestartReference(t *testing.T) {
	reference := os.Getenv("BORINGSSL_TLS_REFERENCE")
	if reference == "" {
		t.Skip("run python -m tools verify to enable the upstream reference")
	}
	for _, tc := range []struct {
		name, version, features string
		want, cause             error
	}{
		{"TLS12", "12", "-", nil, nil},
		{"TLS13", "13", "brotli", nil, nil},
		{"wrong_name", "13", "expect-failure", base.ERR_CERT_COMMON_NAME_INVALID, nil},
		{"untrusted", "13", "brotli+expect-failure", base.ERR_CERT_AUTHORITY_INVALID, nil},
		{"client_auth12", "12", "certreq+expect-failure", base.ERR_SSL_CLIENT_AUTH_CERT_NEEDED, ssl.ErrClientAuthCertNeeded},
		{"client_auth13", "13", "certreq+expect-failure", base.ERR_SSL_CLIENT_AUTH_CERT_NEEDED, ssl.ErrClientAuthCertNeeded},
		{"key_usage", "13", "expect-failure", base.ERR_SSL_KEY_USAGE_INCOMPATIBLE, bssl.SSL_R_KEY_USAGE_BIT_INCORRECT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			dir := t.TempDir()
			certPath, keyPath := filepath.Join(dir, "root.pem"), filepath.Join(dir, "key.pem")
			usage := "digitalSignature,keyEncipherment,keyCertSign"
			key := []string{"ec", "-pkeyopt", "ec_paramgen_curve:P-256"}
			if tc.name == "key_usage" {
				// SSLCredential::SetLeafCert rejects EC keys without
				// digitalSignature before the test server can listen.
				key = []string{"rsa:2048"}
				usage = "keyEncipherment,keyCertSign"
			}
			gen := exec.CommandContext(ctx, "openssl", "req", "-new", "-x509", "-nodes", "-sha256", "-days", "2",
				"-subj", "/CN=proxy.example", "-addext", "subjectAltName=DNS:proxy.example", "-addext", "keyUsage="+usage,
				"-addext", "extendedKeyUsage=serverAuth", "-keyout", keyPath, "-out", certPath,
				"-newkey")
			gen.Args = append(gen.Args, key...)
			if out, err := gen.CombinedOutput(); err != nil {
				t.Fatalf("generate certificate: %v %s", err, out)
			}
			cipher := "0x1301"
			if tc.version == "12" {
				cipher = "ECDHE-ECDSA-AES128-GCM-SHA256"
			}
			cmd := exec.CommandContext(ctx, filepath.Join(reference, "server"), certPath, keyPath, tc.version,
				"29", cipher, "http/1.1", tc.features, "1")
			cmd.Stderr = os.Stderr
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cmd.ProcessState == nil {
					cancel()
					_ = cmd.Wait()
				}
			}()
			cfg := sampleConfig()
			cfg.Protocol = "https"
			if _, err = fmt.Fscan(bufio.NewReader(out), &cfg.Port); err != nil {
				t.Fatal(err)
			}
			if tc.name != "untrusted" {
				cfg.RootCAs, err = os.ReadFile(certPath)
				if err != nil {
					t.Fatal(err)
				}
			}
			if tc.name == "wrong_name" {
				cfg.ServerName = "other.example"
			}
			var resolves, dials int
			attempts := 1
			if tc.want == nil {
				attempts = 2
			}
			cfg.Resolve = func(ctx context.Context, host string) (netip.Addr, error) {
				resolves++
				if host != cfg.Server {
					return netip.Addr{}, testutil.ErrUnexpectedNetwork
				}
				return netip.MustParseAddr("127.0.0.1"), nil
			}
			cfg.Dialer = testutil.DialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
				dials++
				if dials > attempts || network != "tcp" || addr != "127.0.0.1:"+strconv.Itoa(cfg.Port) {
					return nil, testutil.ErrUnexpectedNetwork
				}
				if dials < attempts {
					return &handshakeConn{readErr: io.EOF}, nil
				}
				raw, err := new(net.Dialer).DialContext(ctx, network, addr)
				if err == nil {
					raw.SetDeadline(time.Now().Add(5 * time.Second))
				}
				return raw, err
			})
			c, err := NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			conn, err := testSSLConnect(t, ctx, c)
			if conn != nil {
				defer conn.Close()
			}
			if !errors.Is(err, tc.want) || tc.cause != nil && !errors.Is(err, tc.cause) || (conn == nil) != (err != nil) {
				t.Fatalf("handshake returned %v, want %v wrapping %v", err, tc.want, tc.cause)
			}
			if resolves != attempts || dials != attempts {
				t.Fatalf("resolved %d, dialed %d, want %d", resolves, dials, attempts)
			}
			if conn != nil {
				var metadata [10]byte
				if _, err = io.ReadFull(conn, metadata[:]); err != nil {
					t.Fatal(err)
				}
				if _, err = io.WriteString(conn, "restart"); err != nil {
					t.Fatal(err)
				}
				if err = conn.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				if echo, err := io.ReadAll(conn); err != nil || string(echo) != "restart" {
					t.Fatalf("echo %q: %v", echo, err)
				}
			}
			if err = cmd.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
