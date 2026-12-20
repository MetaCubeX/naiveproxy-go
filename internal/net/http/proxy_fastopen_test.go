package http

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

func TestFastOpenPendingAndLateIO(t *testing.T) {
	for _, tc := range []struct {
		name                              string
		scheme                            base.ProxyScheme
		transportError, pending, lateRead error
	}{
		{"h2-reset", base.SchemeHTTPS, base.ERR_HTTP2_SERVER_REFUSED_STREAM, io.EOF, io.EOF},
		{"h3-reset", base.SchemeQUIC, base.ERR_QUIC_PROTOCOL_ERROR, base.ERR_QUIC_PROTOCOL_ERROR, base.ERR_SOCKET_NOT_CONNECTED},
		{"h2-refusal", base.SchemeHTTPS, nil, base.ERR_TUNNEL_CONNECTION_FAILED, base.ERR_SOCKET_NOT_CONNECTED},
		{"h3-refusal", base.SchemeQUIC, nil, base.ERR_TUNNEL_CONNECTION_FAILED, base.ERR_SOCKET_NOT_CONNECTED},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := setupSession(t)
			s.st.headerErr = tc.transportError
			client := testProxy(&testDelegate{tunnel: RequestHeaders{{"fastopen", "1"}}})
			client.Chain = testChain(tc.scheme, 443)
			conn, err := s.connect(context.Background(), client, endpoint)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			var stream spdy.Stream
			switch socket := conn.(type) {
			case *spdyProxyClientSocket:
				stream = socket.Stream
			case *quicProxyClientSocket:
				stream = socket.Stream
			}
			c := stream.(*fastOpenConn)
			if tc.transportError != nil {
				s.st.headers <- nil
			} else {
				s.st.headers <- headerblock.New(common.Headers{{Name: ":status", Value: "403"}})
			}
			select {
			case <-c.ready:
			case <-time.After(time.Second):
				t.Fatal("response callback did not finish")
			}
			if c.err != tc.pending {
				t.Fatalf("pending callback %v, want %v", c.err, tc.pending)
			}
			if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, tc.lateRead) || !errors.Is(err, tc.pending) {
				t.Fatalf("late Read: %d, %v", n, err)
			}
			if n, err := conn.Write([]byte("late")); n != 0 || !errors.Is(err, base.ERR_SOCKET_NOT_CONNECTED) {
				t.Fatalf("late Write: %d, %v", n, err)
			}
		})
	}
}

func TestFastOpenReadHeadersOptional(t *testing.T) {
	ctx := context.Background()
	reply := headerblock.New(common.Headers{{Name: ":status", Value: "200"}})
	failure := headerblock.New(common.Headers{{Name: ":status", Value: "407"}, {Name: "proxy-authenticate", Value: "Basic"}})
	// An immediate reply leaves read_headers_pending_ disengaged.
	s, _ := setupSession(t)
	client := testProxy(&testDelegate{tunnel: RequestHeaders{{"fastopen", "1"}}})
	q := newQuicProxyClientSocket(s.st, client.Chain, client.Chain.Length()-1, endpoint, newAuthController(AuthProxy, makeProxyURL(client.Chain.Last()), base.NetworkAnonymizationKey{}, client.HTTPAuthCache, client.httpAuthHandlerFactory), client.ProxyDelegate)
	s.st.headers <- reply
	if err := q.connect(ctx); err != nil || q.readHeadersPending != optionalUnset || q.nextState != quicConnectComplete {
		t.Fatalf("immediate QUIC reply: %v, pending %d, state %v", err, q.readHeadersPending, q.nextState)
	}
	// The first asynchronous completion sets the contained bool to false.
	// Another callback still sees the optional, even though its value is false.
	q = newQuicProxyClientSocket(s.st, client.Chain, client.Chain.Length()-1, endpoint, newAuthController(AuthProxy, makeProxyURL(client.Chain.Last()), base.NetworkAnonymizationKey{}, client.HTTPAuthCache, client.httpAuthHandlerFactory), client.ProxyDelegate)
	// Drive the two asynchronous cases without starting a Go reader.
	q.nextState = quicGenerateAuthToken
	if err := q.doLoop(ctx, nil); err != nil || q.readHeadersPending != optionalTrue {
		t.Fatalf("pending QUIC reply: %v, pending %d", err, q.readHeadersPending)
	}
	if err := q.onReadResponseHeadersComplete(ctx, reply, nil); err != nil || q.readHeadersPending != optionalFalse {
		t.Fatalf("completed QUIC reply: %v, pending %d", err, q.readHeadersPending)
	}
	if err := q.onReadResponseHeadersComplete(ctx, failure, nil); err != base.ERR_PROXY_AUTH_REQUESTED || q.nextState != quicDisconnected {
		t.Fatalf("late QUIC authentication: %v, state %v", err, q.nextState)
	}

	client = testProxy(&testDelegate{tunnel: RequestHeaders{{"fastopen", "1"}}})
	h2 := newSpdyProxyClientSocket(s.st, client.Chain, client.Chain.Length()-1, endpoint, newAuthController(AuthProxy, makeProxyURL(client.Chain.Last()), base.NetworkAnonymizationKey{}, client.HTTPAuthCache, client.httpAuthHandlerFactory), client.ProxyDelegate)
	h2.nextState = spdyGenerateAuthToken
	if err := h2.doLoop(ctx, nil); err != nil || h2.readHeadersPending != optionalTrue {
		t.Fatalf("pending SPDY reply: %v, pending %d", err, h2.readHeadersPending)
	}
	if err := h2.onHeadersReceived(ctx, reply); err != nil || h2.readHeadersPending != optionalFalse {
		t.Fatalf("completed SPDY reply: %v, pending %d", err, h2.readHeadersPending)
	}
	if err := h2.onHeadersReceived(ctx, failure); err != base.ERR_PROXY_AUTH_REQUESTED || h2.nextState != spdyDisconnected {
		t.Fatalf("late SPDY authentication: %v, state %v", err, h2.nextState)
	}
}

// Keep the transport inside Close after the proxy has rejected CONNECT.
type blockedFastOpenClose struct {
	net.Conn
	closing chan struct{}
	release chan struct{}
}

func (c *blockedFastOpenClose) Close() error {
	close(c.closing)
	<-c.release
	return c.Conn.Close()
}
func (c *blockedFastOpenClose) Write(data []byte) (int, error) {
	return len(data), nil
}
func TestFastOpenRejectBeforeStreamClose(t *testing.T) {
	for name, scheme := range map[string]base.ProxyScheme{"h2": base.SchemeHTTPS, "h3": base.SchemeQUIC} {
		t.Run(name, func(t *testing.T) {
			s, _ := setupSession(t)
			raw := &blockedFastOpenClose{s.st.Conn, make(chan struct{}), make(chan struct{})}
			s.st.Conn = raw
			client := testProxy(&testDelegate{tunnel: RequestHeaders{{"fastopen", "1"}}})
			client.Chain = testChain(scheme, 443)
			conn, err := s.connect(context.Background(), client, endpoint)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			defer close(raw.release)
			s.st.headers <- headerblock.New(common.Headers{{Name: ":status", Value: "403"}})
			select {
			case <-raw.closing:
			case <-time.After(time.Second):
				t.Fatal("transport was not closed")
			}
			if n, err := conn.Write([]byte("late")); n != 0 || !errors.Is(err, base.ERR_SOCKET_NOT_CONNECTED) || !errors.Is(err, base.ERR_TUNNEL_CONNECTION_FAILED) {
				t.Fatalf("Write during stream close = %d, %v", n, err)
			}
			if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if n, err := conn.Read(make([]byte, 1)); n != 0 || !errors.Is(err, base.ERR_SOCKET_NOT_CONNECTED) || !errors.Is(err, base.ERR_TUNNEL_CONNECTION_FAILED) {
				t.Fatalf("Read during stream close = %d, %v", n, err)
			}
		})
	}
}

func TestSpdyProxyCloseBeforeHeaders(t *testing.T) {
	for _, tc := range []struct {
		name        string
		start, want spdyProxySocketState
		cancel      bool
		err         error
	}{
		{"connecting", spdyReadReplyComplete, spdyDisconnected, false, base.ERR_HTTP2_SERVER_REFUSED_STREAM},
		{"fast open", spdyOpen, spdyClosed, false, io.EOF},
		{"cancelled", spdyOpen, spdyDisconnected, true, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			socket := spdyProxyClientSocket{nextState: tc.start}
			var result error = base.ERR_HTTP2_SERVER_REFUSED_STREAM
			if tc.start == spdyOpen {
				socket.useFastOpen, socket.readHeadersPending = true, optionalTrue
			}
			if tc.cancel {
				cancel()
				result = ctx.Err()
			}
			if got := socket.onStreamResponse(ctx, nil, result); got != tc.err || socket.nextState != tc.want || socket.response.headers != nil {
				t.Fatalf("got %v in state %d, response %v", got, socket.nextState, socket.response)
			}
		})
	}
}
