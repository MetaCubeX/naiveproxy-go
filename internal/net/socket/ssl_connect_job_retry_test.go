package socket

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

// Exercise the actual SSLClientSocket, including its asynchronous BIO.
type handshakeTransport struct {
	trackedTCPConn
	peer    netip.AddrPort
	request bytes.Buffer
	reply   []byte
	err     error
}

func (c *handshakeTransport) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.peer) }

func (c *handshakeTransport) Write(p []byte) (int, error) { return c.request.Write(p) }

// The server fixture has already accepted the request when it sends the reply.
func (c *handshakeTransport) WriteAsync(p []byte, _ func(int, error)) (int, error) {
	return c.Write(p)
}

func (c *handshakeTransport) Read(p []byte) (int, error) {
	if len(c.reply) == 0 {
		return 0, c.err
	}
	n := copy(p, c.reply)
	c.reply = c.reply[n:]
	return n, nil
}

func TestSSLConnectJobHandshakeRetry(t *testing.T) {
	alert := func(level, code byte) []byte { return []byte{21, 3, 3, 0, 2, level, code} }
	for _, tc := range []struct {
		name     string
		reply    []byte
		err      error
		attempts int
		result   base.NetError
	}{
		{"eof", nil, io.EOF, 2, base.ERR_CONNECTION_CLOSED},
		{"reset", nil, io.ErrClosedPipe, 2, base.ERR_CONNECTION_RESET},
		{"close_notify", alert(1, 0), io.EOF, 2, base.ERR_SSL_PROTOCOL_ERROR},
		{"handshake_failure", alert(2, 40), io.EOF, 2, base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH},
		{"protocol_version", alert(2, 70), io.EOF, 2, base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH},
		{"access_denied", alert(2, 49), io.EOF, 2, base.ERR_SSL_PROTOCOL_ERROR},
		{"invalid_ccs", []byte{20, 3, 3, 0, 1, 2}, io.EOF, 2, base.ERR_SSL_PROTOCOL_ERROR},
		{"bad_certificate", alert(2, 42), io.EOF, 1, base.ERR_BAD_SSL_CLIENT_AUTH_CERT},
		{"bad_record_mac", alert(2, 20), io.EOF, 1, base.ERR_SSL_BAD_RECORD_MAC_ALERT},
		{"unrecognized_name", alert(2, 112), io.EOF, 1, base.ERR_SSL_UNRECOGNIZED_NAME_ALERT},
		{"timeout", nil, context.DeadlineExceeded, 1, base.ERR_TIMED_OUT},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var attempts []*handshakeTransport
			var resolved int
			var endpoint netip.AddrPort
			network := Network{
				Resolve: func(context.Context) (ServiceEndpoint, error) {
					resolved++
					if resolved > tc.attempts || len(attempts) != resolved-1 {
						t.Errorf("unexpected resolve %d after %d dials", resolved, len(attempts))
					}
					if resolved > 1 && attempts[0].closes != 1 {
						t.Error("still owns old transport at restart")
					}
					endpoint = netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(resolved)}), 443)
					return ServiceEndpoint{AddrPort: endpoint}, nil
				},
				Dial: func(_ context.Context, network string, addr netip.AddrPort) (net.Conn, error) {
					if network != "tcp" || addr != endpoint || len(attempts) != resolved-1 {
						t.Error("unexpected dial", network, addr)
					}
					c := &handshakeTransport{peer: addr, reply: tc.reply, err: tc.err}
					attempts = append(attempts, c)
					return c, nil
				},
			}
			params := SSLSocketParams{HostAndPort: base.HostPortPair{Host: "proxy.example", Port: 443}}
			client := ssl.NewClientContext(ssl.NewNaiveConfigService(), nil)
			client.Runner = testRunner(t)
			socket, err := testutil.Await(client.Runner, func(done func(ssl.ClientSocket, error)) (ssl.ClientSocket, error) {
				return network.ConnectSSL(context.Background(), nil, client, params, done)
			})
			client.Runner.Close()
			if socket != nil || !errors.Is(err, tc.result) || resolved != tc.attempts || len(attempts) != tc.attempts {
				t.Fatalf("socket=%v err=%v want=%v resolve=%d dial=%d", socket, err, tc.result, resolved, len(attempts))
			}
			for i, c := range attempts {
				wire := c.request.Bytes()
				if c.closes != 1 || len(wire) < 43 || wire[0] != 22 || wire[5] != 1 || !bytes.Contains(wire, []byte("proxy.example")) {
					t.Fatalf("attempt %d: closes=%d, ClientHello bytes=%d", i, c.closes, len(wire))
				}
				if i > 0 && bytes.Equal(wire[11:43], attempts[0].request.Bytes()[11:43]) {
					t.Fatal("retry reused the previous ClientHello random")
				}
			}
		})
	}
}
