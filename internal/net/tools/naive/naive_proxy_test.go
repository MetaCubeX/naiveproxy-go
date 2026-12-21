package naive

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

type scriptedSession struct {
	beforeHeaders func() <-chan struct{}
	runner        *chromium.SingleThreadTaskRunner
	key           http.SpdySessionKey
	active        atomic.Int32
	record        func(testutil.Request) *scriptedStream
	goingAway     atomic.Bool
	done          chan struct{}
	once          sync.Once
}

type scriptedRequest struct {
	ctx      context.Context
	delegate spdy.StreamDelegate
	localFin bool
	priority base.RequestPriority
	*scriptedStream
	session   *scriptedSession
	closeOnce sync.Once
}

func (s *scriptedSession) NewStreamRequest() spdy.StreamRequest {
	s.active.Add(1)
	return &scriptedRequest{session: s}
}

func (r *scriptedRequest) StartRequest(ctx context.Context, priority base.RequestPriority, _ func(error)) error {
	if err := ctx.Err(); err != nil {
		_ = r.Close()
		return err
	}
	r.ctx, r.priority = ctx, priority
	return nil
}

func (r *scriptedRequest) CancelRequest() {}

func (r *scriptedRequest) ReleaseStream() spdy.ClientStream { return r }

func (r *scriptedRequest) SetPriority(priority base.RequestPriority) {
	r.priority = priority
}

func (r *scriptedRequest) SetDelegate(d spdy.StreamDelegate) { r.delegate = d }

func (r *scriptedRequest) SendRequestHeaders(headers *common.HttpHeaderBlock, status spdy.SendStatus) error {
	endStream := status == spdy.NoMoreDataToSend
	r.localFin = endStream
	if err := r.ctx.Err(); err != nil {
		return err
	}
	send := func() {
		if r.delegate == nil {
			return
		}
		// Record submission in SendRequestHeaders. The write completion and
		// any response arrive on the next turn of the network sequence.
		r.scriptedStream = r.session.record(testutil.Request{Headers: headerblock.Consolidated(headers), Priority: r.priority, EndStream: endStream})
		r.scriptedStream.request = r
		r.session.runner.PostTask(r.onHeadersSent)
	}
	if before := r.session.beforeHeaders; before != nil {
		if resume := before(); resume != nil {
			go func() {
				select {
				case <-resume:
					r.session.runner.PostTask(send)
				case <-r.ctx.Done():
				}
			}()
			return base.ERR_IO_PENDING
		}
	}
	send()
	return base.ERR_IO_PENDING
}

func (r *scriptedRequest) onHeadersSent() {
	if r.delegate == nil {
		return
	}
	r.delegate.OnHeadersSent()
	if r.delegate == nil {
		return
	}
	if !r.responsePending {
		r.onHeadersReceived(r.response)
		return
	}
	go func() {
		headers, err := r.ReadResponse(context.Background())
		r.session.runner.PostTask(func() {
			if r.delegate == nil {
				return
			}
			if err != nil {
				r.finish(err)
				return
			}
			r.onHeadersReceived(headers)
		})
	}()
}

func (r *scriptedRequest) onHeadersReceived(headers *common.HttpHeaderBlock) {
	r.delegate.OnHeadersReceived(headers)
	if r.delegate != nil {
		r.receiveData()
	}
}

func (r *scriptedRequest) receiveData() {
	buf := make([]byte, 16<<10)
	base.HostStream{Conn: r, Runner: r.session.runner}.ReadAsync(buf, func(n int, err error) {
		if r.delegate == nil {
			return
		}
		if n > 0 {
			r.delegate.OnDataReceived(spdy.NewBuffer(buf[:n]))
		}
		if r.delegate == nil {
			return
		}
		if err == nil {
			r.receiveData()
		} else if err != io.EOF {
			r.finish(err)
		} else if r.reusable {
			r.delegate.OnDataReceived(nil)
		} else {
			r.finish(nil)
		}
	})
}

func (r *scriptedRequest) SendData(b []byte, status spdy.SendStatus) {
	r.localFin = status == spdy.NoMoreDataToSend
	base.HostStream{Conn: r, Runner: r.session.runner}.WriteAsync(b, func(_ int, err error) {
		if r.delegate == nil {
			return
		}
		if err != nil {
			r.finish(err)
			return
		}
		r.delegate.OnDataSent()
	})
}

func (r *scriptedRequest) Transport() base.StreamSocket {
	return base.HostStream{Conn: r, Runner: r.session.runner}
}
func (r *scriptedRequest) IsOpen() bool                             { return r.delegate != nil && r.reusable }
func (r *scriptedRequest) IsLocallyClosed() bool                    { return r.localFin }
func (r *scriptedRequest) FinInFlight() bool                        { return false }
func (r *scriptedRequest) PendingSendData() *base.DrainableIOBuffer { return nil }

func (r *scriptedRequest) finish(err error) {
	r.closeOnce.Do(func() {
		d := r.delegate
		r.delegate = nil
		if r.scriptedStream != nil {
			_ = r.scriptedStream.Close()
		}
		if d != nil {
			d.OnClose(err)
		}
		if r.session.active.Add(-1) == 0 && r.session.goingAway.Load() {
			_ = r.session.Close()
		}
	})
}

func (r *scriptedRequest) Cancel(err error) { r.finish(err) }

func (r *scriptedRequest) Close() error {
	r.finish(base.ERR_ABORTED)
	return nil
}

func (s *scriptedSession) Close() error {
	s.once.Do(func() { s.goingAway.Store(true); close(s.done) })
	return nil
}

func (s *scriptedSession) CanOpenStream() bool { return !s.goingAway.Load() }

type scriptedStream struct {
	net.Conn
	response        *common.HttpHeaderBlock
	responsePending bool
	allowHeaders    chan struct{}
	reusable        bool
	request         *scriptedRequest
	closed          chan struct{}
	once            sync.Once
	body            io.Reader
	readStarted     chan struct{}
	wrote           chan struct{}
}

func readyStream() *scriptedStream {
	return &scriptedStream{
		response: headerblock.New(common.Headers{{Name: ":status", Value: "200"}}), closed: make(chan struct{}), body: strings.NewReader(""),
	}
}

func (s *scriptedStream) CloseWrite() error { return nil }
func (s *scriptedStream) Close() error      { s.once.Do(func() { close(s.closed) }); return nil }
func (s *scriptedStream) ReadResponse(ctx context.Context) (*common.HttpHeaderBlock, error) {
	if s.responsePending {
		select {
		case <-s.allowHeaders:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-s.closed:
			return nil, net.ErrClosed
		}
	}
	return s.response, nil
}

func (s *scriptedStream) Read(b []byte) (int, error) {
	if s.readStarted != nil {
		close(s.readStarted)
		<-s.closed
		return 0, net.ErrClosed
	}
	if s.body == nil {
		<-s.closed
		return 0, net.ErrClosed
	}
	return s.body.Read(b)
}

func (s *scriptedStream) Write(b []byte) (int, error) {
	select {
	case <-s.closed:
		return 0, net.ErrClosed
	default:
		if s.wrote != nil {
			s.wrote <- struct{}{}
		}
		return len(b), nil
	}
}

type testOrigin struct {
	beforeHeaders func() <-chan struct{}
	runner        *chromium.SingleThreadTaskRunner
	http.ClientSocketFactory
	mu       sync.Mutex
	sessions []*scriptedSession
	requests []testutil.Request
	respond  func(testutil.Request) *scriptedStream
	wrote    chan struct{}
}

func (o *testOrigin) record(r testutil.Request) *scriptedStream {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.requests = append(o.requests, r)
	st := readyStream()
	if o.respond != nil {
		st = o.respond(r)
	}
	if headerblock.Get(r.Headers, ":method") == "CONNECT" {
		st.body = nil
		st.wrote = o.wrote
	}
	return st
}

func (o *testOrigin) NewTCPConnectJob(ctx context.Context, runner *chromium.SingleThreadTaskRunner) *socket.ConnectJob {
	st := readyStream()
	st.body = io.MultiReader(strings.NewReader("HTTP/1.1 200 OK\r\n\r\n"), &scriptedStream{closed: st.closed})
	return originJob(ctx, runner, &base.HostStream{Conn: st, Runner: runner}, nil)
}

func originJob(ctx context.Context, runner *chromium.SingleThreadTaskRunner, conn socket.StreamSocket, rv error) *socket.ConnectJob {
	job := &socket.ConnectJob{Context: ctx, Runner: runner}
	job.ConnectJobImpl = &testutil.ConnectJob{
		Start: func() error { job.SetSocket(conn); return rv },
	}
	return job
}

func (o *testOrigin) NewSSLConnectJob(ctx context.Context, client *ssl.ClientContext, _ socket.SSLSocketParams) *socket.ConnectJob {
	return originJob(ctx, client.Runner, &testutil.SSLClientSocket{Conn: &captureSocket{}}, nil)
}

// Keep the scripted proxy and its stream lifetime entirely in the test
// peer. Real session insertion, drain and reuse use wire tests in http.
func (o *testOrigin) FindAvailableSession(key http.SpdySessionKey) spdy.Session {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, s := range o.sessions {
		if s.key == key && s.CanOpenStream() {
			return s
		}
	}
	return nil
}

func (o *testOrigin) CreateAvailableSessionFromSocket(key http.SpdySessionKey, _ ssl.ClientSocket) (spdy.Session, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	s := &scriptedSession{beforeHeaders: o.beforeHeaders, runner: o.runner, key: key, record: o.record, done: make(chan struct{})}
	o.sessions = append(o.sessions, s)
	return s, nil
}

func (o *testOrigin) CloseCurrentIdleSessions() {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, s := range o.sessions {
		if s.active.Load() == 0 {
			_ = s.Close()
		}
	}
}

func (o *testOrigin) Close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, s := range o.sessions {
		_ = s.Close()
	}
}

func (o *testOrigin) attach(p *Proxy) {
	o.runner = p.session.Runner
	p.session.SpdySessionPool = o
}

func mustParseOptions(o Options) Config {
	cfg := NewConfig()
	if err := cfg.Parse(o); err != nil {
		panic(err)
	}
	return cfg
}

func (o *testOrigin) proxy(t *testing.T, concurrency int) *Proxy {
	t.Helper()
	p := NewProxy(mustParseOptions(Options{
		Proxy: "https://demo:pass@proxy.test:8443", ExtraHeaders: "X-Extra: test", InsecureConcurrency: concurrency,
	}), http.NetworkSessionContext{ClientSocketFactory: o})
	o.attach(p)
	t.Cleanup(p.Close)
	return p
}

func (o *testOrigin) session(index int) *scriptedSession {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.sessions[index]
}

func (o *testOrigin) sessionCount() int { o.mu.Lock(); defer o.mu.Unlock(); return len(o.sessions) }
func (o *testOrigin) log() []testutil.Request {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]testutil.Request(nil), o.requests...)
}

var target = url.SchemeHostPort{Scheme: "http", Host: "target.invalid", Port: 443}

func dialProxy(t *testing.T, p *Proxy) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := p.DialContext(ctx, target)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type blockedOrigin struct {
	http.ClientSocketFactory
	started chan struct{}
}

func (o *blockedOrigin) NewTCPConnectJob(ctx context.Context, runner *chromium.SingleThreadTaskRunner) *socket.ConnectJob {
	job := &socket.ConnectJob{Context: ctx, Runner: runner}
	job.ConnectJobImpl = &testutil.ConnectJob{Start: func() error {
		go func() {
			select {
			case o.started <- struct{}{}:
				<-ctx.Done()
			case <-ctx.Done():
			}
			runner.PostTask(func() {
				if job.Delegate != nil {
					job.NotifyDelegateOfCompletion(ctx.Err())
				}
			})
		}()
		return base.ERR_IO_PENDING
	}}
	return job
}

func TestAcceptSubmitsBeforeNextDial(t *testing.T) {
	cfg := mustParseOptions(Options{Proxy: "http://proxy.test:8080", InsecureConcurrency: 2})
	o := &blockedOrigin{started: make(chan struct{})}
	p := NewProxy(cfg, http.NetworkSessionContext{ClientSocketFactory: o})
	defer p.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() {
			_, err := p.DialContext(ctx, target)
			results <- err
		}()
		select {
		case <-o.started:
			var n int
			var accepted *connection
			var distinct bool
			p.session.Runner.Call(func() {
				n = len(p.connectionByID)
				accepted = p.connectionByID[uint32(i)]
				distinct = i == 0 || p.tunnels[0].nak != p.tunnels[1].nak
			})
			if n != i+1 || accepted == nil || !distinct {
				t.Fatalf("dial %d submitted out of order or reused its predecessor's key", i)
			}
		case err := <-results:
			t.Fatalf("dial %d finished before transport release: %v", i, err)
		case <-ctx.Done():
			t.Fatalf("dial %d did not start while the previous connect was pending", i)
		}
	}
	cancel()
	for i := 0; i < 2; i++ {
		if err := <-results; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled dial: %v", err)
		}
	}
}

func TestPreambleResources(t *testing.T) {
	// A link split across two reads, duplicate paths, a non-default origin,
	// and images. Secondary requests never answer; CONNECT must still start.
	const prefix = "<link href='/base.css'><script src='asset.js?x=1'></script>"
	html := prefix + strings.Repeat(" ", maxBufferSize-len(prefix)-7) + "<img src='dir/../i.png'><link href='/base.css#frag'><img src='https://other.test:8443/b.jpg'><img src='//proxy.test/a.png'><img src='bad.txt'>"
	o := &testOrigin{respond: func(r testutil.Request) *scriptedStream {
		st := readyStream()
		switch headerblock.Get(r.Headers, ":path") {
		case "/":
			st.response.Insert(":status", "404")
			st.body = strings.NewReader(html)
		case "":
		default:
			st.responsePending = true
		}
		return st
	}}
	p := o.proxy(t, 1)
	c := dialProxy(t, p)
	defer c.Close()
	entries := o.log()
	want := []string{"GET /", "GET /base.css", "GET /asset.js?x=1", "HEAD /i.png", "CONNECT "}
	if len(entries) != len(want) {
		t.Fatalf("requests: %d", len(entries))
	}
	for i, r := range entries {
		h := r.Headers
		if got := headerblock.Get(h, ":method") + " " + headerblock.Get(h, ":path"); got != want[i] {
			t.Fatalf("%d: got %q", i, got)
		}
		if i < len(want)-1 {
			if !r.EndStream || headerblock.Get(h, ":authority") != "proxy.test:8443" || headerblock.Get(h, "proxy-authorization") != "" || headerblock.Get(h, "x-extra") != "" || headerblock.Get(h, "padding") != "" {
				t.Fatal(h)
			}
			if i != 0 && headerblock.Get(h, "referer") != "https://proxy.test:8443/" {
				t.Fatal(h)
			}
		} else if r.EndStream || headerblock.Get(h, ":authority") != "target.invalid:443" || headerblock.Get(h, "proxy-authorization") != "Basic ZGVtbzpwYXNz" || headerblock.Get(h, "x-extra") != "test" || headerblock.Get(h, "padding") == "" {
			t.Fatal(h)
		}
	}
	if entries[0].Priority != base.Highest || entries[1].Priority != base.Highest || entries[2].Priority != base.Lowest {
		t.Fatal("wire priority mismatch")
	}
}

type preambleFinalRead struct {
	net.Conn
	emptyFirst bool
	calls      int
	err        error
}

func (s *preambleFinalRead) Read(p []byte) (int, error) {
	if s.emptyFirst {
		s.emptyFirst = false
		return 0, nil
	}
	s.calls++
	if s.calls != 1 {
		return 0, io.ErrClosedPipe
	}
	return copy(p, "<script src='last.js'>"), s.err
}

func TestPreambleIndexAndEndpointPort(t *testing.T) {
	origin := new(testOrigin)
	g := newTestTunnel(origin.proxy(t, 1)).urlGetter
	defer g.close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := g.submit(ctx, 0, true); err != nil {
		t.Fatal(err)
	}

	// DoReadComplete appends by size_t index. Only the artificial
	// SchemeHostPort passed to the multiplexed socket uses uint16_t.
	const wrap = 1 << 16
	empty := new(preambleRequest)
	for len(g.requests) < wrap-1 {
		g.requests = append(g.requests, empty)
	}
	root := g.requests[0]
	root.readBuffer = []byte("<img src='/last.png'><link href='/next.css'>")
	var err error
	g.session.Runner.Call(func() { err = g.doReadComplete(0, len(root.readBuffer), nil) })
	if err != nil {
		t.Fatal(err)
	}
	g.wait()
	if len(g.requests) != wrap+1 || g.requests[wrap].path != "/next.css" {
		t.Fatalf("request table contains %d entries", len(g.requests))
	}
	got := origin.log()
	if len(got) != 3 {
		t.Fatalf("got %d requests", len(got))
	}
	for i, want := range []string{"/", "/last.png", "/"} {
		if path := headerblock.Get(got[i].Headers, ":path"); path != want {
			t.Fatalf("request %d path %q, want %q", i, path, want)
		}
	}
}

func TestPreambleEmptyRead(t *testing.T) {
	// First a Go read without progress, then a prefix and terminal error.
	body := &preambleFinalRead{emptyFirst: true, err: io.ErrUnexpectedEOF}
	r := &preambleGetterSourceStream{socket: inlineStream{body}}
	var dest [128]byte
	n, err := r.ReadData(dest[:], nil)
	if err != nil || string(dest[:n]) != "<script src='last.js'>" {
		t.Fatalf("lost data after an empty read: %q, %v", dest[:n], err)
	}
	if n, err = r.ReadData(dest[:], nil); n != 0 || err != io.ErrUnexpectedEOF || body.calls != 1 {
		t.Fatalf("lost terminal error: %d, %v, calls=%d", n, err, body.calls)
	}
}

func TestPreambleFinalRead(t *testing.T) {
	for _, terminal := range []error{io.EOF, io.ErrUnexpectedEOF} {
		// A Go Reader can complete a single call with both data and an error.
		// Exercise that boundary directly. SPDY delivers separate events.
		body := &preambleFinalRead{err: terminal}
		o := new(testOrigin)
		p := o.proxy(t, 1)
		g := newTestTunnel(p).urlGetter
		done := make(chan error, 1)
		p.session.Runner.Call(func() {
			req, err := g.beginJob(0)
			if err != nil {
				done <- err
				return
			}
			req.nextState = preambleRead
			req.upstream = &preambleGetterSourceStream{socket: base.HostStream{Conn: body, Runner: p.session.Runner}}
			req.callback = func(rv error) { done <- rv }
			g.onIOComplete(0, 0, nil)
		})
		var err error
		select {
		case err = <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("root preamble did not complete")
		}
		g.wait()
		g.close()
		want := terminal
		if terminal == io.EOF {
			want = nil
		}
		if err != want || body.calls != 1 {
			t.Fatalf("terminal %v, got %v after %d reads", terminal, err, body.calls)
		}
		if requests := o.log(); len(requests) != 1 || headerblock.Get(requests[0].Headers, ":path") != "/last.js" {
			t.Fatalf("lost final preamble data on %v", terminal)
		}
	}
}

func TestPreambleEncodings(t *testing.T) {
	for _, tc := range []struct {
		file     string
		index    int
		encoding string
	}{
		{"deflate", 0, "gzip"}, {"deflate", 1, "deflate"}, {"deflate", 2, "deflate"}, {"brotli", 0, "br"}, {"brotli", 1, "gzip, br"}, {"zstd", 0, "zstd"},
	} {
		t.Run(tc.encoding, func(t *testing.T) {
			fixture, err := os.ReadFile("../../filter/testdata/" + tc.file + ".bin")
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < tc.index; i++ {
				fixture = fixture[4+binary.LittleEndian.Uint32(fixture):]
			}
			body := fixture[4 : 4+binary.LittleEndian.Uint32(fixture)]
			o := &testOrigin{respond: func(r testutil.Request) *scriptedStream {
				st := readyStream()
				if headerblock.Get(r.Headers, ":path") == "/" {
					st.response.Insert("content-encoding", tc.encoding)
					st.body = bytes.NewReader(body)
				}
				return st
			}}
			p := o.proxy(t, 1)
			c := dialProxy(t, p)
			defer c.Close()
			entries := o.log()
			if len(entries) != 4 || headerblock.Get(entries[1].Headers, ":path") != "/site.css" || headerblock.Get(entries[2].Headers, ":path") != "/scripts/site.js" || headerblock.Get(entries[3].Headers, ":method") != "CONNECT" {
				t.Fatalf("requests: %+v", entries)
			}
		})
	}
}

func TestNaiveConfigDefaults(t *testing.T) {
	for _, tc := range []struct {
		android      bool
		idle, tunnel int
	}{{false, 600, 1800}, {true, 300, 600}} {
		for _, cfg := range []Options{{}, {IdleTimeout: 1}, {TunnelTimeout: 2}, {IdleTimeout: 3, TunnelTimeout: 4}} {
			want := cfg
			if want.IdleTimeout == 0 {
				want.IdleTimeout = tc.idle
			}
			if want.TunnelTimeout == 0 {
				want.TunnelTimeout = tc.tunnel
			}
			cfg.Proxy = "http://target.invalid:443"
			parsed := defaultConfig(tc.android)
			if err := parsed.Parse(cfg); err != nil {
				t.Fatal(err)
			}
			if parsed.idleTimeout != want.IdleTimeout || parsed.tunnelTimeout != want.TunnelTimeout {
				t.Fatalf("android=%v: idle/tunnel=%d/%d, want %d/%d", tc.android, parsed.idleTimeout, parsed.tunnelTimeout, want.IdleTimeout, want.TunnelTimeout)
			}
		}
	}
	if idleCheckPeriod != time.Minute {
		t.Fatal("unexpected cleanup period")
	}
}

// Let NaiveConnection::Push reach the peer before advancing a test clock.
// A Write to the local socket may return while those bytes are still queued.
func (o *testOrigin) writeAndWait(t *testing.T, c net.Conn, payload string) {
	t.Helper()
	if n, err := c.Write([]byte(payload)); err != nil || n != len(payload) {
		t.Fatalf("write: %d, %v", n, err)
	}
	select {
	case <-o.wrote:
		// The host goroutine can report the write before Push records
		// lastWriteTime. Finish that task before advancing the test clock.
		if !o.runner.Call(func() {}) {
			t.Fatal("network sequence stopped during write")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("server did not receive data")
	}
}

func TestCustomIdleAndTunnelTimeout(t *testing.T) {
	o := &testOrigin{wrote: make(chan struct{}, 1)}
	p := NewProxy(mustParseOptions(Options{Proxy: "https://proxy.test:443", IdleTimeout: 7, TunnelTimeout: 3}), http.NetworkSessionContext{ClientSocketFactory: o})
	o.attach(p)
	defer p.Close()
	var elapsed atomic.Int64
	start := time.Unix(1700000000, 0)
	p.nullTicks = time.Unix(0, 0)
	p.now = func() time.Time { return start.Add(chromium.Nanoseconds(elapsed.Load())) }
	a := dialProxy(t, p)
	elapsed.Store(int64(3 * time.Second))
	b := dialProxy(t, p)
	if o.sessionCount() != 1 {
		t.Fatal("rotation on equality")
	}
	o.writeAndWait(t, a, "x")
	elapsed.Add(int64(700 * time.Millisecond))
	p.sweep(p.now()) // expired even before the next dial
	if _, err := b.Write([]byte("expired")); err == nil {
		t.Fatal("unused stream still live")
	}
	if !o.session(0).CanOpenStream() {
		t.Fatal("closed on exactly a tenth of the idle interval")
	}
	c := dialProxy(t, p)
	if o.sessionCount() != 2 {
		t.Fatal("no rotation")
	}
	o.writeAndWait(t, c, "c")
	elapsed.Add(999)
	p.sweep(p.now())
	if !o.session(0).CanOpenStream() {
		t.Fatal("closed during the same microsecond as the idle deadline")
	}
	elapsed.Add(1)
	p.sweep(p.now())
	if _, err := a.Write([]byte("expired")); err == nil || o.session(0).CanOpenStream() {
		t.Fatal("retired stream retained")
	}
	o.writeAndWait(t, c, "active")
}

func TestTunnelRotationAndIdle(t *testing.T) {
	o := &testOrigin{wrote: make(chan struct{}, 1)}
	p := o.proxy(t, 1)
	var n atomic.Int64
	start := time.Unix(1700000000, 0)
	p.nullTicks = time.Unix(0, 0)
	p.now = func() time.Time { return start.Add(chromium.Nanoseconds(n.Load())) }
	a := dialProxy(t, p)
	slot := &p.tunnels[0]
	key := slot.nak
	n.Store(int64(p.tunnelTimeout))
	b := dialProxy(t, p)
	if o.sessionCount() != 1 {
		t.Fatal("rotated on equality")
	}
	n.Add(999)
	sameTick := dialProxy(t, p)
	if o.sessionCount() != 1 {
		t.Fatal("rotated before the first tick past the deadline")
	}
	_ = sameTick.Close()
	n.Add(1)
	c := dialProxy(t, p)
	o.writeAndWait(t, c, "c")
	if o.sessionCount() != 2 {
		t.Fatal("failed to rotate")
	}
	if &p.tunnels[0] != slot || slot.nak == key || a.(*connection).networkAnonymizationKey() != key ||
		b.(*connection).networkAnonymizationKey() != key || c.(*connection).networkAnonymizationKey() != slot.nak {
		t.Fatal("rotation must replace the slot key without changing existing connections")
	}
	o.writeAndWait(t, a, "a")
	p.sweep(p.now())
	o.writeAndWait(t, a, "a")
	n.Add(int64(p.idleTimeout / 10))
	p.sweep(p.now())
	if _, err := b.Write([]byte("b")); err == nil {
		t.Fatal("inactive old connection not expired")
	}
	o.writeAndWait(t, a, "a")
	if !o.session(0).CanOpenStream() {
		t.Fatal("rotation closed active transport")
	}
	n.Add(int64(p.idleTimeout/10 + time.Microsecond))
	p.sweep(p.now())
	if o.session(0).CanOpenStream() {
		t.Fatal("old transport retained after last stream")
	}
	o.writeAndWait(t, c, "c")
	n.Add(int64(p.idleTimeout + time.Microsecond))
	p.sweep(p.now())
	if _, err := c.Write([]byte("c")); err == nil {
		t.Fatal("failed to clean up")
	}
	_ = a.Close()
	_ = b.Close()
	_ = c.Close()
}

func TestGoAwayAndPartitioning(t *testing.T) {
	o := new(testOrigin)
	p := o.proxy(t, 2)
	a := dialProxy(t, p)
	b := dialProxy(t, p)
	if o.sessionCount() != 2 {
		t.Fatal("keys not partitioned")
	}
	first := o.session(0)
	first.goingAway.Store(true)
	c := dialProxy(t, p)
	if o.sessionCount() != 3 {
		t.Fatal("GOAWAY session reused")
	}
	if _, err := a.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-first.done:
		t.Fatal("existing stream interrupted")
	default:
	}
	_ = a.Close()
	select {
	case <-first.done:
	case <-time.After(2 * time.Second):
		t.Fatal("old session retained")
	}
	_ = b.Close()
	_ = c.Close()
}

func TestPreambleCancellation(t *testing.T) {
	started := make(chan struct{})
	o := &testOrigin{respond: func(r testutil.Request) *scriptedStream {
		st := readyStream()
		st.readStarted = started
		return st
	}}
	p := o.proxy(t, 1)
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { _, err := p.DialContext(ctx, target); result <- err }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("preamble not read")
	}
	other, stop := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer stop()
	if _, err := p.DialContext(other, target); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("preamble survived caller")
	}
	if len(o.log()) != 1 {
		t.Fatal("canceled request generated CONNECT")
	}
}

func TestPreambleLimit(t *testing.T) {
	// The root retains its handle. Fill the only other slot before the
	// requests arrive. CSS wins over the earlier image on release.
	started := make(chan struct{})
	o := &testOrigin{respond: func(r testutil.Request) *scriptedStream {
		st := readyStream()
		switch headerblock.Get(r.Headers, ":path") {
		case "/":
			st.body = strings.NewReader("<img src='a.png'><link href='b.css'><img src='c.gif'>")
		case "/b.css":
			st.readStarted = started
		}
		return st
	}}
	p := o.proxy(t, 1)
	p.session.NormalSocketPoolManager.MaxSocketsPerProxyChain = 2
	slot := reserveSlot(t, p.session, false)
	c := dialProxy(t, p)
	if len(o.log()) != 2 {
		t.Fatal("a queued socket exceeded the limit")
	}
	_ = c.Close()
	p.session.Runner.Call(slot.Reset)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("CSS was not released")
	}
	if entries := o.log(); len(entries) != 3 {
		t.Fatalf("%d requests", len(entries))
	}
	p.Close()
}

func TestIdleCleanupBeforeFirstWriteOnYoungClock(t *testing.T) {
	o := &testOrigin{wrote: make(chan struct{}, 1)}
	p := o.proxy(t, 1)
	boot := time.Unix(1700000000, 0)
	p.nullTicks = boot
	var elapsed atomic.Int64
	elapsed.Store(int64(30 * time.Second))
	p.now = func() time.Time { return boot.Add(time.Duration(elapsed.Load())) }
	c := dialProxy(t, p)
	second := dialProxy(t, p)
	elapsed.Store(int64(p.idleTimeout))
	p.sweep(p.now())
	o.writeAndWait(t, c, "first")
	elapsed.Add(int64(time.Microsecond))
	p.sweep(p.now())
	if _, err := second.Write([]byte("late")); err == nil {
		t.Fatal("unused stream outlived the monotonic timeout")
	}
	o.writeAndWait(t, c, "second")
}

func TestIdleCleanupBeforeFirstWrite(t *testing.T) {
	o := &testOrigin{wrote: make(chan struct{}, 1)}
	p := o.proxy(t, 1)
	p.nullTicks = p.now().Add(-p.idleTimeout - time.Second)
	empty := dialProxy(t, p)
	active := dialProxy(t, p)
	o.writeAndWait(t, active, "a")
	p.sweep(p.now())
	if _, err := empty.Write([]byte("late")); err == nil {
		t.Fatal("null last write retained")
	}
	o.writeAndWait(t, active, "b")
}

func TestIdleCleanupDuringConnect(t *testing.T) {
	started := make(chan struct{})
	o := &testOrigin{respond: func(r testutil.Request) *scriptedStream {
		st := readyStream()
		if headerblock.Get(r.Headers, ":method") == "CONNECT" {
			st.responsePending = true
			close(started)
		}
		return st
	}}
	p := o.proxy(t, 1)
	p.nullTicks = p.now().Add(-p.idleTimeout - time.Second)
	result := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() { _, err := p.DialContext(ctx, target); result <- err }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("CONNECT not started")
	}
	p.sweep(p.now())
	if err := <-result; !errors.Is(err, base.ERR_TIMED_OUT) {
		t.Fatal(err)
	}
}

func newTestTunnel(p *Proxy) *tunnel {
	t := &tunnel{nak: base.CreateTransient(), deadline: p.now().Add(p.tunnelTimeout)}
	t.urlGetter = newPreambleGetter(p.ctx, p.session, t.nak, p.delegate)
	return t
}

func TestProxyAcceptCancellation(t *testing.T) {
	origin := new(testOrigin)
	p := origin.proxy(t, 2)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if c, err := p.DialContext(ctx, target); c != nil || err != context.Canceled {
		t.Fatalf("canceled accept returned %v, %v", c, err)
	}
	p.session.Runner.Call(func() {
		if p.nextState != proxyAcceptComplete || len(p.acceptReady) != 1 || p.nextID != 0 || len(p.tunnels) != 0 || len(origin.log()) != 0 {
			t.Error("canceled accept started a preamble or consumed a slot")
		}
	})
	session := p.session
	limits := session.NormalSocketPoolManager
	if limits.MaxSocketsPerProxyChain != 2048 || limits.MaxSocketsPerGroup != 2040 || limits.UsedIdleSocketTimeout != time.Minute {
		t.Fatal("wrong Naive socket pool limits")
	}
	c := dialProxy(t, p)
	defer c.Close()
	p.session.Runner.Call(func() {
		if p.nextState != proxyAcceptComplete || len(p.acceptReady) != 1 || p.nextID != 1 || len(p.tunnels) != 1 || len(origin.log()) != 2 {
			t.Error("first successful accept did not use slot zero")
		}
	})
}

func TestPreambleHeadersAreIndexedByServer(t *testing.T) {
	o := new(testOrigin)
	p := o.proxy(t, 2)
	a, b := newTestTunnel(p), newTestTunnel(p)
	defer a.urlGetter.close()
	defer b.urlGetter.close()
	if a.urlGetter == b.urlGetter || a.nak == b.nak || a.urlGetter.session != b.urlGetter.session {
		t.Fatal("expected distinct keys and getters in the same network session")
	}
	var headers http.RequestHeaders
	a.urlGetter.addHeaders("/a.js", "js", &headers)
	chain := p.session.Chain
	a.urlGetter.delegate.setPreambleRequestHeaders(chain.Last(), 1, headers)
	var got http.RequestHeaders
	b.urlGetter.delegate.OnBeforePreambleRequest(chain, 0, 1, &got)
	if got.ToString() != headers.ToString() {
		t.Fatalf("missing server header vector: %s", got.ToString())
	}
	response := &http.ResponseHeaders{}
	b.urlGetter.delegate.OnPreambleHeadersReceived(chain, 0, 1, response)
	if a.urlGetter.delegate.getPreambleResponseHeaders(chain.Last(), 1) != response {
		t.Fatal("response slot is not server-scoped")
	}
	second := base.NewProxyChain([]base.ProxyServer{
		base.NewProxyServer(base.SchemeHTTPS, base.HostPortPair{Host: "proxy.test", Port: 443}),
	})
	got = nil
	p.delegate.OnBeforePreambleRequest(second, 0, 1, &got)
	if got != nil || p.delegate.getPreambleResponseHeaders(second.Last(), 1) != nil {
		t.Fatal("different servers shared preamble headers")
	}
	other := o.proxy(t, 1)
	other.delegate.OnBeforePreambleRequest(chain, 0, 1, &got)
	if got != nil || other.delegate.getPreambleResponseHeaders(chain.Last(), 1) != nil {
		t.Fatal("independent clients shared headers")
	}
}

// ReleaseSocket checks the socket before it can start the next pool request.
// The previous connection must already be absent at that point.
type releaseProbe struct {
	base.HostStream
	conn     *connection
	released chan bool
}

func (s *releaseProbe) IsConnectedAndIdle() bool {
	p := s.conn.proxy
	_, live := p.connectionByID[s.conn.id]
	s.released <- live
	return false
}

func targetGroup(t *testing.T, key base.NetworkAnonymizationKey) socket.GroupID {
	t.Helper()
	id, err := socket.NewGroupID(target, key)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestCloseRemovesConnectionBeforeReleasingSlot(t *testing.T) {
	for _, how := range []string{"read EOF", "disconnect", "cancel connect"} {
		t.Run(how, func(t *testing.T) {
			p := NewProxy(NewConfig(), http.NetworkSessionContext{})
			defer p.Close()
			key := base.CreateTransient()
			c := newConnection(7, p, key)
			local, remote := net.Pipe()
			defer remote.Close()
			defer local.Close()
			s := &releaseProbe{HostStream: base.HostStream{Conn: local, Runner: p.session.Runner}, conn: c, released: make(chan bool, 1)}
			var rv error
			id := targetGroup(t, key)
			p.session.Runner.Call(func() {
				rv = c.serverSocketHandle.Init(context.Background(), p.session.GetSocketPool(), id, base.MaximumPriority, false,
					func(ctx context.Context) *socket.ConnectJob { return originJob(ctx, p.session.Runner, s, nil) }, func(error) { t.Error("unexpected asynchronous connection") })
			})
			if rv != nil {
				t.Fatal(rv)
			}
			c.server = newPaddingSocket(base.HostStream{Conn: s, Runner: p.session.Runner}, paddingNone, serverSide)
			c.fullDuplex = true
			var result, err error
			if how == "cancel connect" {
				result = context.Canceled
			}
			p.session.Runner.Call(func() {
				p.connectionByID[c.id] = c
				c.dial = &dialRequest{conn: c, ctx: context.Background(), callback: func(rv error) { err = rv }}
				p.handleConnectResult(c, result)
				if result != nil && (p.findConnection(c.id) != nil || c.serverSocketHandle.Socket != s) {
					t.Error("failed Connect must erase the connection and defer socket release")
				}
			})
			if err != result {
				t.Fatal(err)
			}
			if result == nil {
				if how == "read EOF" {
					remote.Close()
				} else {
					_ = c.Close()
				}
			}
			if receive(t, s.released) {
				t.Fatal("socket released while the connection was still active")
			}
		})
	}
}

type reservedSlot struct{ base.HostStream }

func (reservedSlot) IsConnectedAndIdle() bool { return false }
func (reservedSlot) Close() error             { return nil }

func reserveSlot(t *testing.T, session *http.NetworkSession, wantStalled bool) *socket.ClientSocketHandle {
	t.Helper()
	handle := new(socket.ClientSocketHandle)
	var rv error
	id := targetGroup(t, base.CreateTransient())
	session.Runner.Call(func() {
		rv = handle.Init(context.Background(), session.GetSocketPool(), id, base.Lowest, true,
			func(ctx context.Context) *socket.ConnectJob {
				return originJob(ctx, session.Runner, reservedSlot{}, nil)
			}, func(error) { t.Error("unexpected asynchronous slot assignment") })
	})
	if wantStalled {
		if rv != base.ERR_IO_PENDING {
			t.Fatalf("expected stalled slot, got %v", rv)
		}
		var canceled bool
		session.Runner.Call(func() { canceled = handle.CancelRequest(true) })
		if !canceled {
			t.Fatal("slot handed out early")
		}
	} else if rv != nil {
		t.Fatal(rv)
	}
	return handle
}

type requestSlot struct {
	reservedSlot
	index int
	order *[]int
}

func (s requestSlot) Close() error { return nil }

func (s requestSlot) IsConnectedAndIdle() bool {
	*s.order = append(*s.order, s.index)
	return false
}

func occupyRequestSlot(t *testing.T, g *preambleGetter, i, label int, order *[]int) {
	t.Helper()
	s := requestSlot{index: label, order: order}
	var rv error
	id := targetGroup(t, base.CreateTransient())
	g.session.Runner.Call(func() {
		rv = g.requests[i].serverSocketHandle.Init(context.Background(), g.session.GetSocketPool(), id, base.Lowest, true,
			func(ctx context.Context) *socket.ConnectJob { return originJob(ctx, g.session.Runner, s, nil) }, func(error) { t.Error("unexpected asynchronous request") })
	})
	if rv != nil {
		t.Fatal(rv)
	}
}

func TestPreambleTunnelDestructionOrder(t *testing.T) {
	p := (&testOrigin{}).proxy(t, 1<<30)
	var order []int
	if len(p.tunnels) != 0 {
		t.Fatal("allocated partitions before the first request")
	}
	p.tunnels = make([]tunnel, 4)
	for _, i := range []int{2, 0, 3, 1} {
		tn := newTestTunnel(p)
		occupyRequestSlot(t, tn.urlGetter, 0, i, &order)
		p.tunnels[i] = *tn
	}
	p.Close()
	if len(order) != 4 || order[0] != 3 || order[1] != 2 || order[2] != 1 || order[3] != 0 {
		t.Fatalf("release order %v", order)
	}
}

func TestPreambleRequestDestructionOrder(t *testing.T) {
	for _, how := range []string{"rotate", "close"} {
		t.Run(how, func(t *testing.T) {
			p := (&testOrigin{}).proxy(t, 1)
			g := newTestTunnel(p).urlGetter
			defer g.close()
			var order []int
			for i := 0; i < 6; i++ {
				if i > 0 {
					g.requests = append(g.requests, &preambleRequest{})
				}
				occupyRequestSlot(t, g, i, i, &order)
			}
			// The first handle still owns an outstanding read. Its stale
			// completion must be ignored once the vector has been destroyed.
			req, err := g.beginJob(0)
			if err != nil {
				t.Fatal(err)
			}
			job := req.pending
			if how == "rotate" {
				g.retire()
			} else {
				g.close()
			}
			g.session.Runner.Call(func() { job.onIOComplete(0, io.EOF) })
			if job.ctx.Err() == nil {
				t.Fatal("outstanding read was not cancelled")
			}
			if len(order) != 6 {
				t.Fatal(order)
			}
			for i, idx := range order {
				if idx != 5-i {
					t.Fatalf("release order %v", order)
				}
			}
		})
	}
}

func TestRepeatedStartOneKeepsPendingJob(t *testing.T) {
	started := make(chan *scriptedStream, 2)
	origin := &testOrigin{respond: func(testutil.Request) *scriptedStream {
		st := readyStream()
		st.responsePending = true
		st.allowHeaders = make(chan struct{})
		st.readStarted = make(chan struct{})
		started <- st
		return st
	}}
	p := origin.proxy(t, 1)
	g := newTestTunnel(p).urlGetter
	defer g.close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := g.submit(ctx, 0, false); err != nil {
		t.Fatal(err)
	}
	var first *scriptedStream
	select {
	case first = <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	_ = g.submit(ctx, -1, false)
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// The new request is the only waiter. Complete the first job, while
	// the second one is still waiting for its response headers.
	close(first.allowHeaders)
	select {
	case <-first.readStarted:
	case <-first.closed:
		t.Fatal("StartOne disconnected the old job")
	case <-ctx.Done():
		t.Fatal("new request did not take over the first stream")
	}
}

func TestPreambleRestartDuringResourceSubmission(t *testing.T) {
	started := make(chan struct{})
	resume := make(chan struct{}, 1)
	first := readyStream()
	first.body = strings.NewReader("<link href='held.css'><script src='next")
	var restarted bool
	o := &testOrigin{respond: func(r testutil.Request) *scriptedStream {
		st := readyStream()
		switch headerblock.Get(r.Headers, ":path") {
		case "/":
			if !restarted {
				restarted = true
				return first
			}
			st.body = strings.NewReader(".js'>")
		case "/held.css":
			st.responsePending = true
			st.allowHeaders = resume
			close(started)
		}
		return st
	}}
	g := newTestTunnel(o.proxy(t, 1)).urlGetter
	defer g.close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	defer close(resume)
	// Force both StartOne calls to choose the root.
	g.delegate.entropy = bytes.NewReader(make([]byte, 16))
	_ = g.submit(ctx, -1, false)
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	second := make(chan struct{})
	go func() { _ = g.submit(ctx, -1, false); close(second) }()
	select {
	case <-first.closed:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	resume <- struct{}{}
	<-second
	g.wait()
	log := o.log()
	if len(log) != 4 || headerblock.Get(log[3].Headers, ":path") != "/next.js" {
		t.Fatalf("restart lost the previous root read: got %d requests", len(log))
	}
}

func TestStartOneReturnsWithPendingHeaders(t *testing.T) {
	// The pool can hand the first job's result to the second request
	// before the second job has even queued its HEADERS.
	first := readyStream()
	first.responsePending = true
	first.allowHeaders = make(chan struct{})
	submitted, blocked, second := make(chan struct{}), make(chan struct{}), make(chan struct{})
	resume := make(chan struct{}, 1)
	o := &testOrigin{beforeHeaders: func() <-chan struct{} {
		select {
		case <-submitted:
			close(blocked)
			return resume
		default:
			return nil
		}
	}, respond: func(testutil.Request) *scriptedStream {
		select {
		case <-submitted:
			close(second)
			return readyStream()
		default:
			close(submitted)
			return first
		}
	}}
	g := newTestTunnel(o.proxy(t, 1)).urlGetter
	defer g.close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	defer close(resume)
	if err := g.submit(ctx, 0, false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-submitted:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	returned := make(chan struct{})
	go func() { _ = g.submit(ctx, -1, false); close(returned) }()
	select {
	case <-blocked:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// StartOne submits without waiting for either set of HEADERS.
	select {
	case <-returned:
	case <-ctx.Done():
		t.Fatal("StartOne waited for HEADERS")
	}
	close(first.allowHeaders)
	g.wait()
	select {
	case <-second:
		t.Fatal("second job bypassed its blocked header write")
	default:
	}
	resume <- struct{}{}
	select {
	case <-second:
	case <-ctx.Done():
		t.Fatal("second job was lost when the first completed")
	}
}

func TestPreambleHandleReuseAndRetirement(t *testing.T) {
	var peers []*scriptedStream
	o := &testOrigin{respond: func(r testutil.Request) *scriptedStream {
		st := readyStream()
		st.reusable = true
		peers = append(peers, st)
		return st
	}}
	p := o.proxy(t, 1)
	p.session.NormalSocketPoolManager.MaxSocketsPerProxyChain = 1
	tunnel := newTestTunnel(p)
	g := tunnel.urlGetter
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := func(want int) {
		t.Helper()
		if err := g.submit(ctx, 0, true); err != nil {
			t.Fatal(err)
		}
		if len(peers) != want {
			t.Fatalf("issued %d GETs, want %d", len(peers), want)
		}
	}
	start(1)
	start(1)
	for i := 0; i < 32; i++ {
		_ = g.submit(ctx, -1, false)
	}
	if len(peers) != 1 || g.requests[0].pending != nil {
		t.Fatal("reused handle created more work")
	}
	// Holding a socket keeps its group active even though the body ended.
	reserveSlot(t, p.session, true)
	p.session.Runner.Call(func() { peers[0].request.finish(nil) })
	start(2)
	select {
	case <-peers[0].closed:
	default:
		t.Fatal("stale socket retained")
	}
	// An already accepted stream can outlive GOAWAY. Only a fresh
	// request, after that stream ends, must open a replacement session.
	o.session(0).goingAway.Store(true)
	start(2)
	p.session.Runner.Call(func() { peers[1].request.finish(nil) })
	g.releaseClosedStreams()
	select {
	case <-peers[1].closed:
	default:
		t.Fatal("closed preamble stream retained after GOAWAY")
	}
	start(3)
	if o.sessionCount() != 2 {
		t.Fatal("unavailable session was reused")
	}
	start(3)
	p.session.Runner.Call(func() { peers[2].request.delegate.OnDataReceived(spdy.NewBuffer([]byte{1})) })
	start(4)
	g.close()
	for _, st := range peers {
		select {
		case <-st.closed:
		default:
			t.Fatal("socket leaked on getter shutdown")
		}
	}
	p.session.Runner.Call(reserveSlot(t, p.session, false).Reset)
}

func TestCloseWhilePreambleIsQueued(t *testing.T) {
	o := new(testOrigin)
	p := o.proxy(t, 1)
	p.session.NormalSocketPoolManager.MaxSocketsPerProxyChain = 1
	slot := reserveSlot(t, p.session, false)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := p.DialContext(ctx, target); done <- err }()
	for {
		queued := false
		p.session.Runner.Call(func() {
			if len(p.tunnels) > 0 && p.tunnels[0].urlGetter != nil {
				queued = p.tunnels[0].urlGetter.requests[0].pending != nil
			}
		})
		if queued {
			break
		}
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		time.Sleep(time.Millisecond)
	}
	// One accepted request owns the preamble. Other callers are still
	// waiting to submit their accept when cancellation and shutdown race.
	const callers = 16
	waiting := make(chan error, callers)
	canceled, stop := context.WithCancel(ctx)
	for i := 0; i < callers; i++ {
		dialCtx := ctx
		if i%2 == 0 {
			dialCtx = canceled
		}
		go func() { _, err := p.DialContext(dialCtx, target); waiting <- err }()
	}
	stop()
	p.Close()
	if err := <-done; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("pending dial error: %v", err)
	}
	for i := 0; i < callers; i++ {
		select {
		case err := <-waiting:
			if !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
				t.Fatalf("queued dial error: %v", err)
			}
		case <-ctx.Done():
			t.Fatal("queued dial did not observe shutdown")
		}
	}
	slot.Reset()
	if o.sessionCount() != 0 {
		t.Fatal("canceled queued request opened a socket")
	}
}

func TestIdleDisconnectOrder(t *testing.T) {
	p := NewProxy(NewConfig(), http.NetworkSessionContext{})
	p.nullTicks = p.now().Add(-p.idleTimeout - time.Second)
	defer p.Close()
	var order []uint32
	tnl := &tunnel{nak: base.CreateTransient()}
	p.tunnels = []tunnel{*tnl}
	for _, id := range []uint32{9, 0, ^uint32(0), 2, 7, 3} {
		id := id
		c := newConnection(id, p, tnl.nak)
		c.dial = &dialRequest{conn: c, ctx: context.Background(), callback: func(error) { order = append(order, id) }}
		p.connectionByID[id] = c
	}
	p.sweep(p.now())
	want := []uint32{0, 2, 3, 7, 9, ^uint32(0)}
	if len(order) != len(want) {
		t.Fatal(order)
	}
	if len(p.connectionByID) != 0 {
		t.Fatal("idle cleanup left a pending CONNECT in the active map")
	}
	for i, id := range order {
		if id != want[i] {
			t.Fatalf("std::map order: got %v, want %v", order, want)
		}
	}
}

func TestLateConnectCompletionAfterIdleCleanup(t *testing.T) {
	p := NewProxy(NewConfig(), http.NetworkSessionContext{})
	p.nullTicks = p.now().Add(-p.idleTimeout - time.Second)
	defer p.Close()
	tnl := &tunnel{nak: base.CreateTransient()}
	p.tunnels = []tunnel{*tnl}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	old := newConnection(7, p, tnl.nak)
	var result error
	old.dial = &dialRequest{conn: old, ctx: ctx, callback: func(rv error) { result = rv; cancel() }}
	p.connectionByID[old.id] = old
	defer old.disconnect(net.ErrClosed)
	p.sweep(p.now())
	if ctx.Err() == nil || p.connectionByID[old.id] != nil {
		t.Fatal("pending CONNECT was not canceled and removed during cleanup")
	}

	// A wrapped ID may now belong to a later accept. A callback the pool
	// already delivered still owns the old handle, never the new connection.
	next := newConnection(old.id, p, tnl.nak)
	p.connectionByID[next.id] = next
	p.onConnectComplete(old, nil)
	if result != base.ERR_TIMED_OUT {
		t.Fatalf("late success replaced the timeout with %v", result)
	}
	if old.isConnected(clientSide) || old.isConnected(serverSide) || p.connectionByID[next.id] != next {
		t.Fatal("late callback retained the old handle or removed its replacement")
	}
}

func TestLateRunCompletionAfterIDReuse(t *testing.T) {
	p := NewProxy(NewConfig(), http.NetworkSessionContext{})
	defer p.Close()
	old := &connection{id: ^uint32(0)}
	next := &connection{id: old.id}
	p.connectionByID[next.id] = next

	p.onRunComplete(old, base.ERR_CONNECTION_CLOSED)
	if p.findConnection(next.id) != next {
		t.Fatal("a stale run callback removed the replacement connection")
	}
	p.onRunComplete(next, nil)
	if p.findConnection(next.id) != nil {
		t.Fatal("the live run callback did not close the connection")
	}
}

// A root response may start more requests. Rejoin the sequence after
// each completion to observe the resulting set, including replacements.
func (g *preambleGetter) wait() {
	for {
		var waiting <-chan struct{}
		g.session.Runner.Call(func() {
			for _, req := range g.requests {
				if req.pending != nil {
					waiting = req.pending.ctx.Done()
					return
				}
			}
		})
		if waiting == nil {
			return
		}
		<-waiting
	}
}

func (g *preambleGetter) retire() { g.session.Runner.Call(func() { g.reset(false) }) }
func (g *preambleGetter) close() {
	if g.session.Runner == nil {
		g.reset(true)
		return
	}
	g.session.Runner.Call(func() { g.reset(true) })
}

// Only the first root request waits for completion. A resource request
// returns to its host caller once its own submission reaches the pool.
func (g *preambleGetter) submit(ctx context.Context, index int, wait bool) error {
	result := make(chan error, 1)
	var job *preambleJob
	if !g.session.Runner.Call(func() {
		var rv error
		if wait {
			rv = g.start(func(rv error) {
				// Join the sequence after DoCallback releases the read buffer.
				g.session.Runner.PostTask(func() { result <- rv })
			}, index)
		} else if index < 0 {
			g.startOne()
		} else {
			rv = g.start(nil, index)
		}
		if rv != base.ERR_IO_PENDING {
			result <- rv
		} else if wait {
			job = g.requests[index].pending
		} else {
			result <- nil
		}
	}) {
		return context.Canceled
	}
	select {
	case rv := <-result:
		return rv
	case <-ctx.Done():
		if job != nil {
			g.session.Runner.Call(func() {
				if index < len(g.requests) && g.requests[index].pending == job {
					g.cancelJob(g.requests[index], true)
				}
			})
		}
		return ctx.Err()
	case <-g.ctx.Done():
		return g.ctx.Err()
	}
}

func (p *Proxy) sweep(t time.Time) {
	p.session.Runner.Call(func() { p.cleanUpIdleConnections(t) })
}
