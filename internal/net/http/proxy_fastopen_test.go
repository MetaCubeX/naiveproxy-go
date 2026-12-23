package http

import (
	"context"
	"errors"
	"io"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/quic"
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
			s := setupSession(t)
			client := testProxy(t, &testDelegate{tunnel: RequestHeaders{{"fastopen", "1"}}})
			client.Chain = testChain(tc.scheme, 443)
			conn, err := s.connect(context.Background(), client, endpoint)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			var result error
			if _, rv := conn.ReadAsync(make([]byte, 1), func(_ int, err error) { result = err }); rv != base.ERR_IO_PENDING {
				t.Fatal(rv)
			}
			if tc.transportError != nil {
				s.st.deliverHeaders(nil, tc.transportError)
			} else {
				s.st.deliverHeaders(headerblock.New(common.Headers{{Name: ":status", Value: "403"}}), nil)
			}
			if result != tc.pending {
				t.Fatalf("pending callback %v, want %v", result, tc.pending)
			}
			if n, err := conn.ReadAsync(make([]byte, 1), nil); n != 0 || !errors.Is(err, tc.lateRead) || !errors.Is(err, tc.pending) {
				t.Fatalf("late Read: %d, %v", n, err)
			}
			if n, err := conn.WriteAsync([]byte("late"), nil); n != 0 || !errors.Is(err, base.ERR_SOCKET_NOT_CONNECTED) {
				t.Fatalf("late Write: %d, %v", n, err)
			}
		})
	}
}

func TestFastOpenReadHeadersOptional(t *testing.T) {
	reply := headerblock.New(common.Headers{{Name: ":status", Value: "200"}})
	failure := headerblock.New(common.Headers{{Name: ":status", Value: "407"}, {Name: "proxy-authenticate", Value: "Basic"}})
	// An immediate reply leaves read_headers_pending_ disengaged.
	s := setupSession(t)
	client := testProxy(t, &testDelegate{tunnel: RequestHeaders{{"fastopen", "1"}}})
	q := newQuicProxyClientSocket(s.st, new(quic.SessionHandle), client.Chain, client.Chain.Length()-1, endpoint, newAuthController(AuthProxy, makeProxyURL(client.Chain.Last()), base.NetworkAnonymizationKey{}, client.HTTPAuthCache, client.httpAuthHandlerFactory), client.ProxyDelegate)
	s.st.headers = reply
	if err := q.connect(unexpectedCompletion); err != nil || q.readHeadersPending != optionalUnset || q.nextState != quicConnectComplete {
		t.Fatalf("immediate QUIC reply: %v, pending %d, state %v", err, q.readHeadersPending, q.nextState)
	}
	s.st.headers = nil
	// The first asynchronous completion sets the contained bool to false.
	// Another callback still sees the optional, even though its value is false.
	q = newQuicProxyClientSocket(s.st, new(quic.SessionHandle), client.Chain, client.Chain.Length()-1, endpoint, newAuthController(AuthProxy, makeProxyURL(client.Chain.Last()), base.NetworkAnonymizationKey{}, client.HTTPAuthCache, client.httpAuthHandlerFactory), client.ProxyDelegate)
	if err := q.connect(unexpectedCompletion); err != nil || q.readHeadersPending != optionalTrue {
		t.Fatalf("pending QUIC reply: %v, pending %d", err, q.readHeadersPending)
	}
	s.st.deliverHeaders(reply, nil)
	if q.err != nil || q.readHeadersPending != optionalFalse {
		t.Fatalf("completed QUIC reply: %v, pending %d", q.err, q.readHeadersPending)
	}
	q.responseHeaderBlock = *failure
	q.onReadResponseHeadersComplete(failure.TotalBytesUsed(), nil)
	if q.err != base.ERR_PROXY_AUTH_REQUESTED || q.nextState != quicDisconnected {
		t.Fatalf("late QUIC authentication: %v, state %v", q.err, q.nextState)
	}
	s = setupSession(t)

	client = testProxy(t, &testDelegate{tunnel: RequestHeaders{{"fastopen", "1"}}})
	h2 := newSpdyProxyClientSocket(s.st.newSpdyStream(), client.Chain, client.Chain.Length()-1, endpoint, newAuthController(AuthProxy, makeProxyURL(client.Chain.Last()), base.NetworkAnonymizationKey{}, client.HTTPAuthCache, client.httpAuthHandlerFactory), client.ProxyDelegate)
	if err := s.st.runConnect(h2); err != nil || h2.readHeadersPending != optionalTrue {
		t.Fatalf("pending SPDY reply: %v, pending %d", err, h2.readHeadersPending)
	}
	s.st.deliverHeaders(reply, nil)
	if h2.err != nil || h2.readHeadersPending != optionalFalse {
		t.Fatalf("completed SPDY reply: %v, pending %d", h2.err, h2.readHeadersPending)
	}
	h2.OnHeadersReceived(failure)
	if h2.err != base.ERR_PROXY_AUTH_REQUESTED || h2.nextState != spdyDisconnected {
		t.Fatalf("late SPDY authentication: %v, state %v", h2.err, h2.nextState)
	}
}

type observeStreamClose struct {
	spdyStreamDelegate
	closed func()
}

func (o observeStreamClose) OnClose(err error) {
	o.spdyStreamDelegate.OnClose(err)
	o.closed()
}

// A stream can synchronously reenter the proxy socket during teardown.
func TestFastOpenRejectBeforeStreamClose(t *testing.T) {
	for name, scheme := range map[string]base.ProxyScheme{"h2": base.SchemeHTTPS, "h3": base.SchemeQUIC} {
		t.Run(name, func(t *testing.T) {
			s := setupSession(t)
			client := testProxy(t, &testDelegate{tunnel: RequestHeaders{{"fastopen", "1"}}})
			client.Chain = testChain(scheme, 443)
			conn, err := s.connect(context.Background(), client, endpoint)
			if err != nil {
				t.Fatal(err)
			}
			closes := 0
			s.st.onClose = func() {
				closes++
				for _, op := range []func([]byte, func(int, error)) (int, error){conn.ReadAsync, conn.WriteAsync} {
					if n, err := op([]byte("late"), nil); n != 0 || !errors.Is(err, base.ERR_SOCKET_NOT_CONNECTED) || !errors.Is(err, base.ERR_TUNNEL_CONNECTION_FAILED) {
						t.Fatalf("I/O during stream close = %d, %v", n, err)
					}
				}
			}
			if st := s.st.h2; st != nil {
				st.delegate = observeStreamClose{st.delegate, s.st.onClose}
			}
			s.st.deliverHeaders(headerblock.New(common.Headers{{Name: ":status", Value: "403"}}), nil)
			if closes != 0 {
				t.Fatal("CONNECT refusal closed the stream before Disconnect")
			}
			_ = conn.Close()
			if closes != 1 {
				t.Fatalf("stream closed %d times", closes)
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
		{"cancelled", spdyOpen, spdyDisconnected, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := setupSession(t).st.newSpdyStream()
			socket := newSpdyProxyClientSocket(st, testChain(base.SchemeHTTPS, 443), 0, endpoint, nil, nil)
			socket.nextState = tc.start
			var got error
			if tc.start == spdyOpen {
				socket.useFastOpen, socket.readHeadersPending = true, optionalTrue
				socket.ReadAsync(make([]byte, 1), func(_ int, rv error) { got = rv })
			} else {
				socket.readCallback = func(_ int, rv error) { got = rv }
			}
			if tc.cancel {
				socket.Close()
			} else {
				st.session.closeCreatedStream(st, base.ERR_HTTP2_SERVER_REFUSED_STREAM)
			}
			if got != tc.err || socket.nextState != tc.want || socket.response.headers != nil {
				t.Fatalf("got %v in state %d, response %v", got, socket.nextState, socket.response)
			}
		})
	}
}
