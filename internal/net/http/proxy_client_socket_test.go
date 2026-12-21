package http

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/quic"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

type delegateCall struct {
	chain                     base.ProxyChain
	proxyIndex, preambleIndex int
}

type testDelegate struct {
	before, after    delegateCall
	tunnel, preamble RequestHeaders
	result           *ResponseHeaders
	err              error
}

func (d *testDelegate) OnBeforeTunnelRequest(chain base.ProxyChain, index int) (RequestHeaders, error) {
	d.before = delegateCall{chain, index, -1}
	return d.tunnel.Clone(), nil
}
func (d *testDelegate) OnTunnelHeadersReceived(chain base.ProxyChain, index int, h *ResponseHeaders) error {
	d.after = delegateCall{chain, index, -1}
	d.result = h
	return d.err
}
func (d *testDelegate) OnBeforePreambleRequest(chain base.ProxyChain, index, i int, header *RequestHeaders) {
	d.before = delegateCall{chain, index, i}
	*header = d.preamble.Clone()
}
func (d *testDelegate) OnPreambleHeadersReceived(chain base.ProxyChain, index, i int, h *ResponseHeaders) {
	d.after = delegateCall{chain, index, i}
	d.result = h
}

func (d *testDelegate) checkCalls(t *testing.T, chain base.ProxyChain, preambleIndex int, received bool) {
	t.Helper()
	before := delegateCall{chain, chain.Length() - 1, preambleIndex}
	var after delegateCall
	if received {
		after = before
	}
	if !reflect.DeepEqual(d.before, before) || !reflect.DeepEqual(d.after, after) {
		t.Fatalf("delegate before %+v, after %+v; want %+v, %+v", d.before, d.after, before, after)
	}
}

var endpoint = base.HostPortPair{Host: "2001:db8::1", Port: 443}

func testProxy(t *testing.T, d *testDelegate) *NetworkSession {
	server := url.SchemeHostPort{Scheme: "https", Host: "proxy.test", Port: 443}
	session := NewNetworkSession(NewNetworkSessionParams(), NetworkSessionContext{Runner: testutil.NewTaskRunner(), Chain: testChain(base.SchemeHTTPS, 443), ProxyDelegate: d})
	t.Cleanup(session.Close)
	session.HTTPAuthCache = testAuthCache(server, "test", "pass")
	return session
}

func (c *NetworkSession) ConnectHTTP(ctx context.Context, socket net.Conn, endpoint base.HostPortPair) (*ResponseHeaders, error) {
	auth := newAuthController(AuthProxy, makeProxyURL(c.Chain.Last()), base.NetworkAnonymizationKey{}, c.HTTPAuthCache, c.httpAuthHandlerFactory)
	s := newHTTPProxyClientSocket(base.HostStream{Conn: socket, Runner: c.Runner}, endpoint, c.Chain, c.Chain.Length()-1, auth, c.ProxyDelegate)
	err := c.runHTTPConnect(ctx, s)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return s.response.headers, err
}

func (c *NetworkSession) runHTTPConnect(ctx context.Context, s *httpProxyClientSocket) error {
	done := make(chan error, 1)
	c.Runner.PostTask(func() {
		if rv := s.connect(func(rv error) { done <- rv }); rv != base.ERR_IO_PENDING {
			done <- rv
		}
	})
	select {
	case rv := <-done:
		return rv
	case <-ctx.Done():
		c.Runner.Call(func() { _ = s.Close() })
		return ctx.Err()
	}
}

func TestConnectHTTP(t *testing.T) {
	for _, tc := range []struct {
		response string
		received bool
		err      error
	}{
		{"HTTP/1.1 200 OK\r\nx: ok\r\n\r\n", true, nil},
		{"HTTP/1.1 200 OK\r\n\r\nextra", true, base.ERR_TUNNEL_CONNECTION_FAILED},
		{"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nextra", true, base.ERR_TUNNEL_CONNECTION_FAILED},
		{"HTTP/1.1 407\r\nProxy-Authenticate: Basic\r\nX: secret\r\n\r\n", true, base.ERR_PROXY_AUTH_REQUESTED},
		{"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n", true, base.ERR_TUNNEL_CONNECTION_FAILED},
		{"HTTP/1.1 204\r\n\r\n", true, base.ERR_TUNNEL_CONNECTION_FAILED},
		{"abcdefgh", false, base.ERR_TUNNEL_CONNECTION_FAILED},
		{"HTTP/0.9 200\r\n\r\n", false, base.ERR_TUNNEL_CONNECTION_FAILED},
	} {
		d := &testDelegate{tunnel: RequestHeaders{{"padding", "x"}, {"fastopen", "1"}, {"proxy-authorization", "overridden"}}}
		p := testProxy(t, d)
		c, server := net.Pipe()
		var got bytes.Buffer
		done := make(chan struct{})
		go func() {
			defer close(done)
			for !bytes.Contains(got.Bytes(), []byte("\r\n\r\n")) {
				tmp := make([]byte, 256)
				n, err := server.Read(tmp)
				if err != nil {
					return
				}
				got.Write(tmp[:n])
			}
			_, _ = server.Write([]byte(tc.response))
		}()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err := p.ConnectHTTP(ctx, c, endpoint)
		cancel()
		c.Close()
		server.Close()
		<-done
		if err != tc.err || (d.result != nil) != tc.received {
			t.Fatalf("%q: %v %v", tc.response, err, d.result)
		}
		d.checkCalls(t, p.Chain, -1, tc.received)
		if d.result != nil && d.result.StatusCode == 407 && d.result.HasHeader("X") {
			t.Fatal("failed to sanitize 407")
		}
		want := "CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\nProxy-Connection: keep-alive\r\nProxy-Authorization: overridden\r\npadding: x\r\nfastopen: 1\r\n\r\n"
		if got.String() != want {
			t.Fatalf("%q", got.String())
		}
	}
}

// The first Read reports a transport error together with the CONNECT
// response. Subsequent reads cannot recover that error from the transport.
type finalHeaderConn struct {
	net.Conn
	response string
	err      error
	reads    int
}

func (c *finalHeaderConn) Write(b []byte) (int, error) { return len(b), nil }
func (c *finalHeaderConn) IsConnected() bool           { return true }
func (c *finalHeaderConn) IsConnectedAndIdle() bool    { return true }
func (c *finalHeaderConn) Read(b []byte) (int, error) {
	c.reads++
	if c.reads == 1 {
		return copy(b, c.response), c.err
	}
	return 0, io.EOF
}

type inlineSocket struct{ *finalHeaderConn }

func (s *inlineSocket) ReadAsync(buf []byte, _ func(int, error)) (int, error)  { return s.Read(buf) }
func (s *inlineSocket) WriteAsync(buf []byte, _ func(int, error)) (int, error) { return s.Write(buf) }
func (*inlineSocket) CloseWriteAsync(func(int, error)) error                   { return base.ERR_NOT_IMPLEMENTED }

func TestHTTPProxySocketFinalHeaderReadError(t *testing.T) {
	for _, fields := range []string{"", "Content-Length: 0\r\n"} {
		raw := &finalHeaderConn{response: "HTTP/1.1 200 OK\r\n" + fields + "\r\n", err: io.ErrUnexpectedEOF}
		p := testProxy(t, &testDelegate{})
		auth := newAuthController(AuthProxy, makeProxyURL(p.Chain.Last()), base.NetworkAnonymizationKey{}, p.HTTPAuthCache, p.httpAuthHandlerFactory)
		s := newHTTPProxyClientSocket(&inlineSocket{raw}, endpoint, p.Chain, 0, auth, p.ProxyDelegate)
		if err := s.connect(nil); err != nil {
			t.Fatal(err)
		}
		if s.IsConnectedAndIdle() {
			t.Fatal("tunnel with a pending transport error was reusable")
		}
		if n, err := s.ReadAsync(nil, nil); n != 0 || err != nil {
			t.Fatalf("empty read returned %d, %v", n, err)
		}
		if n, err := s.ReadAsync(make([]byte, 1), nil); n != 0 || err != raw.err || raw.reads != 1 {
			t.Fatalf("deferred error returned %d, %v after %d transport reads", n, err, raw.reads)
		}
		if n, err := s.ReadAsync(make([]byte, 1), nil); n != 0 || err != io.EOF || raw.reads != 2 {
			t.Fatalf("subsequent read returned %d, %v after %d transport reads", n, err, raw.reads)
		}
	}
}

type closeCountingSocket struct {
	net.Conn
	closes atomic.Int32
}

func (c *closeCountingSocket) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

func TestHTTPProxySocketCheckDone(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	raw := &closeCountingSocket{Conn: client}
	p := testProxy(t, &testDelegate{})
	auth := newAuthController(AuthProxy, makeProxyURL(p.Chain.Last()), base.NetworkAnonymizationKey{}, p.HTTPAuthCache, p.httpAuthHandlerFactory)
	s := newHTTPProxyClientSocket(base.HostStream{Conn: raw, Runner: p.Runner}, endpoint, p.Chain, 0, auth, p.ProxyDelegate)
	defer s.Close()
	// The proxy can put an arbitrary body after a 407, including in a later
	// read. CheckDone must reject it without accessing the transport.
	s.response.headers = &ResponseHeaders{StatusCode: 407}
	_ = client.SetReadDeadline(time.Now().Add(-time.Second))
	if n, err := s.ReadAsync(make([]byte, 1), nil); n != 0 || err != base.ERR_TUNNEL_CONNECTION_FAILED {
		t.Fatalf("407 response body read: %d, %v", n, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_, _ = server.Read(make([]byte, 1))
		cancel()
	}()
	if err := p.runHTTPConnect(ctx, s); err != context.Canceled {
		t.Fatalf("canceled CONNECT: %v", err)
	}
	_ = s.Close()
	p.Close()
	if raw.closes.Load() != 1 || s.IsConnected() || s.IsConnectedAndIdle() {
		t.Fatalf("socket closed %d times, connected=%t", raw.closes.Load(), s.IsConnected())
	}
}

type pendingHeaderWrite struct {
	socket.StreamSocket
	done   func(int, error)
	writes int
}

func (w *pendingHeaderWrite) WriteAsync(_ []byte, done func(int, error)) (int, error) {
	w.done = done
	w.writes++
	return 0, base.ERR_IO_PENDING
}

func TestCancelWithPartialCONNECTWrite(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	p := testProxy(t, &testDelegate{})
	w := &pendingHeaderWrite{StreamSocket: base.HostStream{Conn: client, Runner: p.Runner}}
	var rv error
	p.Runner.Call(func() {
		auth := newAuthController(AuthProxy, makeProxyURL(p.Chain.Last()), base.NetworkAnonymizationKey{}, p.HTTPAuthCache, p.httpAuthHandlerFactory)
		s := newHTTPProxyClientSocket(w, endpoint, p.Chain, 0, auth, p.ProxyDelegate)
		rv = s.connect(func(error) { t.Error("canceled CONNECT completed") })
		_ = s.Close()
		// The host might have accepted only the first byte before Close.
		if w.done != nil {
			w.done(1, nil)
		}
	})
	if rv != base.ERR_IO_PENDING || w.writes != 1 {
		t.Fatalf("CONNECT result %v, host writes %d", rv, w.writes)
	}
}

func TestHTTPAbort(t *testing.T) {
	c, r := net.Pipe()
	defer r.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	_, err := testProxy(t, &testDelegate{}).ConnectHTTP(ctx, c, endpoint)
	if err != context.DeadlineExceeded {
		t.Fatal(err)
	}
}

type testStream struct {
	headers   *common.HttpHeaderBlock
	delegate  spdy.StreamDelegate
	onHeaders func(*common.HttpHeaderBlock, error)
	onBody    func(error)

	onClose    func()
	body       string
	written    string
	session    *testSession
	detached   bool
	halfClosed bool
	buffered   bool
}

func (s *testStream) Transport() base.StreamSocket { return s }
func (s *testStream) IsClosed() bool               { return s.detached }
func (s *testStream) IsOpen() bool                 { return !s.detached && !s.halfClosed }

func (s *testStream) HasBytesToRead() bool                   { return s.buffered }
func (s *testStream) LocalAddr() net.Addr                    { return nil }
func (s *testStream) RemoteAddr() net.Addr                   { return nil }
func (s *testStream) CloseWriteAsync(func(int, error)) error { return nil }
func (s *testStream) Close() error {
	s.Cancel(base.ERR_ABORTED)
	return nil
}
func (s *testStream) Cancel(err error) {
	s.onBody = nil
	s.detach(err)
	if s.onClose != nil {
		s.onClose()
	}
}
func (s *testStream) detach(err error) {
	s.detached = true
	if d := s.delegate; d != nil {
		s.delegate = nil
		d.OnClose(err)
	}
}
func (s *testStream) ReadAsync(buf []byte, done func(int, error)) (int, error) {
	if s.onHeaders != nil || s.delegate != nil && s.headers == nil && !s.detached {
		s.onBody = func(err error) {
			if err != nil {
				done(0, err)
				return
			}
			done(s.ReadAsync(buf, nil))
		}
		return 0, base.ERR_IO_PENDING
	}
	if s.body == "" {
		return 0, io.EOF
	}
	n := copy(buf, s.body)
	s.body = s.body[n:]
	return n, nil
}
func (s *testStream) WriteAsync(buf []byte, _ func(int, error)) (int, error) {
	if s.detached {
		return 0, base.ERR_SOCKET_NOT_CONNECTED
	}
	s.written += string(buf)
	return len(buf), nil
}
func (s *testStream) ReadBody(buf []byte, done func(int, error)) (int, error) {
	return s.ReadAsync(buf, done)
}
func (s *testStream) CancelReadBody() { s.onBody = nil }
func (s *testStream) SendData(data []byte, status spdy.SendStatus) {
	s.written += string(data)
	s.halfClosed = status == spdy.NoMoreDataToSend
}

func (s *testStream) IsLocallyClosed() bool                    { return s.halfClosed }
func (s *testStream) FinInFlight() bool                        { return false }
func (s *testStream) PendingSendData() *base.DrainableIOBuffer { return nil }
func (s *testStream) WriteStreamData(data []byte, _ bool, _ func(error)) error {
	_, err := s.WriteAsync(data, nil)
	return err
}
func (s *testStream) CloseWrite() error { return nil }

func (s *testStream) ReadInitialHeaders(done func(*common.HttpHeaderBlock, error)) (*common.HttpHeaderBlock, error) {
	if s.headers == nil {
		if s.onHeaders != nil {
			panic("second ReadInitialHeaders while pending")
		}
		s.onHeaders = done
		return nil, base.ERR_IO_PENDING
	}
	return s.headers, nil
}

type testSession struct {
	st  *testStream
	req testutil.Request
}

func unexpectedCompletion(error) { panic("unexpected asynchronous CONNECT completion") }

func (s *testSession) connect(ctx context.Context, session *NetworkSession, endpoint base.HostPortPair) (socket.StreamSocket, error) {
	params := session.createProxyParams(endpoint, session.Chain.Length()-1, base.NetworkAnonymizationKey{})
	j := newHTTPProxyConnectJob(ctx, session, params)
	var err error
	if session.Chain.Last().IsQUIC() {
		q := newQuicProxyClientSocket(testQUICStream{s.st}, new(quic.SessionHandle), params.proxyChain, params.proxyChainIndex, params.endpoint, j.httpAuthController, session.ProxyDelegate)
		j.transportSocket = q
		err = q.connect(unexpectedCompletion)
	} else {
		h2 := newSpdyProxyClientSocket(session.Runner, s.st, params.proxyChain, params.proxyChainIndex, params.endpoint, j.httpAuthController, session.ProxyDelegate)
		j.transportSocket = h2
		err = s.st.runConnect(h2)
	}
	if err != base.ERR_IO_PENDING {
		// A synchronous 407 still notifies the connect job asynchronously.
		done := make(chan error, 1)
		session.Runner.Call(func() {
			j.Delegate = func(rv error) { done <- rv }
			err = j.doHTTPProxyConnectComplete(err)
		})
		if err == base.ERR_IO_PENDING {
			err = <-done
		}
	}
	if err != nil {
		if j.transportSocket != nil {
			_ = j.transportSocket.Close()
		}
		return nil, err
	}
	return j.PassSocket(), nil
}

type testQUICStream struct{ *testStream }

func (st testQUICStream) Reset(code core.RstStreamErrorCode) {
	if code != core.StreamCancelled {
		panic("unexpected QUIC stream reset")
	}
	st.Cancel(base.ERR_ABORTED)
}

func (st testQUICStream) Close() { st.onBody = nil }

func (st testQUICStream) SetPriority(priority core.HttpStreamPriority) {
	if !priority.Incremental || priority.Urgency < 0 || priority.Urgency > int32(base.Highest) {
		panic("unexpected test priority")
	}
	st.session.req.Priority = base.Highest - base.RequestPriority(priority.Urgency)
}

func (st *testStream) SetPriority(value base.RequestPriority) {
	st.session.req.Priority = value
}

func (st *testStream) WriteHeaders(headers *common.HttpHeaderBlock, endStream bool) error {
	st.session.req.Headers = headerblock.Consolidated(headers)
	st.session.req.EndStream = endStream
	return nil
}

func (s *testStream) SetDelegate(d spdy.StreamDelegate) { s.delegate = d }

func (s *testStream) SendRequestHeaders(h *common.HttpHeaderBlock, status spdy.SendStatus) error {
	if err := s.WriteHeaders(h, status == spdy.NoMoreDataToSend); err != nil {
		return err
	}
	return base.ERR_IO_PENDING
}

func (s *testStream) deliverHeaders(h *common.HttpHeaderBlock, err error) {
	s.headers = h
	if s.delegate != nil {
		if err != nil {
			s.detach(err)
		} else {
			s.delegate.OnHeadersReceived(h)
			if s.body != "" && !s.detached {
				s.delegate.OnDataReceived(spdy.NewBuffer([]byte(s.body)))
			}
		}
	} else {
		done := s.onHeaders
		s.onHeaders = nil
		done(h, err)
	}
	if cb := s.onBody; cb != nil {
		s.onBody = nil
		cb(nil)
	}
}

func (s *testStream) runConnect(socket interface{ connect(func(error)) error }) error {
	rv := error(base.ERR_IO_PENDING)
	if err := socket.connect(func(err error) {
		if rv != base.ERR_IO_PENDING {
			panic("duplicate CONNECT completion")
		}
		rv = err
	}); err != base.ERR_IO_PENDING {
		return err
	}
	if s.delegate != nil {
		s.delegate.OnHeadersSent()
	}
	if s.headers != nil {
		s.deliverHeaders(s.headers, nil)
	}
	return rv
}

func setupSession() *testSession {
	s := &testSession{req: testutil.Request{Priority: base.DefaultPriority}}
	s.st = &testStream{session: s}
	return s
}

func TestProxyClientSocketState(t *testing.T) {
	for _, scheme := range []base.ProxyScheme{base.SchemeHTTPS, base.SchemeQUIC} {
		for _, status := range []string{"200", "403"} {
			s := setupSession()
			p := testProxy(t, &testDelegate{})
			p.Chain = testChain(scheme, 443)
			auth := newAuthController(AuthProxy, makeProxyURL(p.Chain.Last()), base.NetworkAnonymizationKey{}, p.HTTPAuthCache, p.httpAuthHandlerFactory)
			var socket proxyClientSocket
			if scheme == base.SchemeQUIC {
				socket = newQuicProxyClientSocket(testQUICStream{s.st}, new(quic.SessionHandle), p.Chain, 0, endpoint, auth, p.ProxyDelegate)
			} else {
				socket = newSpdyProxyClientSocket(p.Runner, s.st, p.Chain, 0, endpoint, auth, p.ProxyDelegate)
			}
			check := func(connected, idle bool) {
				t.Helper()
				if socket.IsConnected() != connected || socket.IsConnectedAndIdle() != idle {
					t.Fatalf("scheme %v status %s: connected=%v idle=%v, want %v %v", scheme, status, socket.IsConnected(), socket.IsConnectedAndIdle(), connected, idle)
				}
			}
			check(false, false)
			s.st.headers = headerblock.New(common.Headers{{Name: ":status", Value: status}})
			err := s.st.runConnect(socket)
			if status == "200" {
				if err != nil {
					t.Fatal(err)
				}
				check(true, true)
				if scheme == base.SchemeHTTPS {
					s.st.delegate.OnDataReceived(spdy.NewBuffer([]byte("x")))
					check(true, false)
					var data [1]byte
					if n, err := socket.ReadAsync(data[:], nil); n != 1 || err != nil || data[0] != 'x' {
						t.Fatal(n, err, data)
					}
					check(true, true)
					s.st.halfClosed = true
					check(true, false)
					s.st.detach(nil)
				} else {
					s.st.buffered = true
					check(true, false)
					s.st.buffered = false
					s.st.detached = true
				}
				check(false, false)
			} else {
				if err != base.ERR_TUNNEL_CONNECTION_FAILED {
					t.Fatal(err)
				}
				check(false, false)
			}
			socket.Close()
			check(false, false)
		}
	}
}

func TestQUICProxyConnectDetachedHandle(t *testing.T) {
	s := setupSession()
	s.st.detached = true
	s.st.headers = headerblock.New(common.Headers{{Name: ":status", Value: "200"}})
	p := testProxy(t, &testDelegate{})
	p.Chain = testChain(base.SchemeQUIC, 443)
	conn, err := s.connect(context.Background(), p, endpoint)
	headers := p.ProxyDelegate.(*testDelegate).result
	if err != base.ERR_CONNECTION_CLOSED || conn != nil || headers != nil || len(s.req.Headers) != 0 {
		t.Fatalf("detached QUIC stream: conn=%v response=%v err=%v sentHeaders=%d", conn, headers, err, len(s.req.Headers))
	}
}

func TestSpdyProxyClientSocket(t *testing.T) {
	for _, q := range []bool{false, true} {
		d := &testDelegate{tunnel: RequestHeaders{{"padding", "a"}, {"x-user", "b"}, {"HOST", "drop"}, {"connection", "c"}, {"Transfer-Encoding", "x"}, {"padding-type-request", "1, 0"}}}
		p := testProxy(t, d)
		if q {
			p.Chain = testChain(base.SchemeQUIC, 443)
		}
		s := setupSession()
		ctx := context.Background()
		s.st.headers = headerblock.New(common.Headers{{Name: ":status", Value: "200"}, {Name: "location", Value: "a\x00b"}})
		_, err := s.connect(ctx, p, endpoint)
		want := common.Headers{{Name: ":method", Value: "CONNECT"}, {Name: ":authority", Value: "[2001:db8::1]:443"}, {Name: "padding", Value: "a"}, {Name: "x-user", Value: "b"}, {Name: "padding-type-request", Value: "1, 0"}, {Name: "proxy-authorization", Value: "Basic dGVzdDpwYXNz"}}
		if !reflect.DeepEqual(s.req.Headers, want) || s.req.EndStream || s.req.Priority != base.Lowest {
			t.Fatalf("%+v", s.req)
		}
		if q && err != base.ERR_QUIC_PROTOCOL_ERROR || !q && err != base.ERR_RESPONSE_HEADERS_MULTIPLE_LOCATION {
			t.Fatal(err)
		}
		d.checkCalls(t, p.Chain, -1, false)
		s = setupSession()
		d.preamble = RequestHeaders{{"_method", "GET"}, {"_path", "/scripts/app.js"}, {"priority", "u=2"}}
		s.st.headers = headerblock.New(common.Headers{{Name: ":status", Value: "404"}, {Name: "content-encoding", Value: "br, gzip\x00deflate"}})
		conn, err := s.connect(ctx, p, base.HostPortPair{Host: "preamble", Port: 2})
		h := d.result
		if !s.req.EndStream || s.req.Priority != base.Low || len(s.req.Headers) != 5 || headerblock.Get(s.req.Headers, ":authority") != "proxy.test" || headerblock.Get(s.req.Headers, ":path") != "/scripts/app.js" || headerblock.Get(s.req.Headers, "proxy-authorization") != "" {
			t.Fatalf("%+v", s.req)
		}
		d.checkCalls(t, p.Chain, 2, true)
		if err != nil || h == nil || h.StatusCode != 404 || strings.Join(h.headerValuesForTest("Content-Encoding"), ";") != "br;gzip;deflate" {
			t.Fatal(h, err)
		}
		conn.Close()
	}
}

func TestFastOpen(t *testing.T) {
	t.Run("spdy", func(t *testing.T) { testFastOpen(t, false) })
	t.Run("quic", func(t *testing.T) { testFastOpen(t, true) })
}

func testFastOpen(t *testing.T, quic bool) {
	for _, status := range []int{200, 403, 0} {
		s := setupSession()
		ctx, cancel := context.WithCancel(context.Background())
		d := &testDelegate{tunnel: RequestHeaders{{"fastopen", "1"}}}
		p := testProxy(t, d)
		if quic {
			p.Chain = testChain(base.SchemeQUIC, 443)
		}
		conn, err := s.connect(ctx, p, endpoint)
		h := d.result
		cancel()
		if err != nil || h != nil || headerblock.Get(s.req.Headers, "fastopen") != "" {
			t.Fatalf("%v %v %v", err, h, s.req)
		}
		socket := conn
		if !socket.IsConnected() || !socket.IsConnectedAndIdle() {
			t.Fatal("Fast Open failed to open before response headers")
		}
		if status == 0 {
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			continue
		}
		written := make(chan writeResult, 1)
		nw, rv := conn.WriteAsync([]byte("early"), func(n int, err error) { written <- writeResult{n, err} })
		if !quic {
			if nw != 0 || rv != base.ERR_IO_PENDING {
				t.Fatal(nw, rv)
			}
			s.st.delegate.OnDataSent()
			r := <-written
			nw, rv = r.n, r.err
			p.Runner.Call(func() {})
		}
		if nw != 5 || rv != nil || s.st.written != "early" {
			t.Fatal(nw, rv, s.st.written)
		}
		s.st.body = "reply"
		buf := make([]byte, 8)
		var n, calls int
		var result error
		if _, rv := conn.ReadAsync(buf, func(count int, err error) { n, result = count, err; calls++ }); rv != base.ERR_IO_PENDING || calls != 0 || s.st.body != "reply" {
			t.Fatal("unverified response body reached the tunnel", rv)
		}
		s.st.deliverHeaders(headerblock.New(common.Headers{{Name: ":status", Value: strconv.Itoa(status)}}), nil)
		if calls != 1 {
			t.Fatalf("read completed %d times", calls)
		}
		if status == 403 && (n != 0 || !errors.Is(result, base.ERR_TUNNEL_CONNECTION_FAILED) || s.st.body != "reply") {
			t.Fatalf("%d %v", n, result)
		}
		if status == 200 && (result != nil || string(buf[:n]) != "reply") {
			t.Fatalf("%d %v", n, result)
		}
		if socket.IsConnected() != (status == 200) || socket.IsConnectedAndIdle() != (status == 200) {
			t.Fatalf("connection state after Fast Open reply %d", status)
		}
		conn.Close()
		d.checkCalls(t, p.Chain, -1, true)
	}
}

func TestQuicFastOpenSynchronousReply(t *testing.T) {
	for _, status := range []int{200, 403, 407} {
		s := setupSession()
		d := &testDelegate{tunnel: RequestHeaders{{"fastopen", "1"}}}
		p := testProxy(t, d)
		p.Chain = testChain(base.SchemeQUIC, 443)
		s.st.headers = headerblock.New(common.Headers{{Name: ":status", Value: strconv.Itoa(status)}, {Name: "proxy-authenticate", Value: "Basic"}})
		conn, err := s.connect(context.Background(), p, endpoint)
		h := d.result
		if h == nil || h.StatusCode != status {
			t.Fatalf("missing synchronous reply for %d: %+v", status, h)
		}
		switch status {
		case 200:
			socket, ok := conn.(*quicProxyClientSocket)
			if err != nil || !ok || socket.stream != (testQUICStream{s.st}) {
				t.Fatalf("synchronous success: %T %v", conn, err)
			}
			conn.Close()
		case 403:
			if err != base.ERR_TUNNEL_CONNECTION_FAILED || conn != nil {
				t.Fatalf("synchronous refusal: %T %v", conn, err)
			}
		case 407:
			if err != base.ERR_PROXY_AUTH_REQUESTED || conn != nil || p.HTTPAuthCache.lookupByPath(url.SchemeHostPortFromURL(makeProxyURL(p.Chain.Last())), AuthProxy, base.NetworkAnonymizationKey{}, "/") != nil {
				t.Fatalf("synchronous auth: %T %v", conn, err)
			}
		}
	}
}

func TestMissingPreambleFieldsNeverWriteHeaders(t *testing.T) {
	for _, q := range []bool{false, true} {
		for _, fields := range []RequestHeaders{{{"_method", "GET"}}, {{"_path", "/"}}} {
			s := setupSession()
			p := testProxy(t, &testDelegate{preamble: fields})
			if q {
				p.Chain = testChain(base.SchemeQUIC, 443)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_, err := s.connect(ctx, p, base.HostPortPair{Host: "preamble", Port: 1})
			cancel()
			if err != base.ERR_INVALID_ARGUMENT || len(s.req.Headers) != 0 {
				t.Fatalf("QUIC=%v fields=%v: headers=%v err=%v", q, fields, s.req.Headers, err)
			}
		}
	}
}

func TestRequestHeadersIterator(t *testing.T) {
	for _, headers := range []RequestHeaders{nil, {{"One", "1"}, {"Two", "2"}}} {
		it := newRequestHeadersIterator(headers)
		for _, h := range headers {
			if !it.getNext() || it.name() != h.Name || it.value() != h.Value {
				t.Fatalf("header mismatch: %+v", h)
			}
		}
		if it.getNext() || it.getNext() {
			t.Fatal("iterator advanced after end")
		}
	}
}
