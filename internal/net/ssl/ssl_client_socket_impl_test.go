package ssl

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// A real network sequence drives both the socket and its BIO. Blocking
// reads and writes only exist for the reference peers in these tests.
func (c *Conn) startTestRunner() {
	ctx := *c.context
	executor := chromium.NewSingleThreadTaskExecutor()
	ctx.Runner = executor.TaskRunner()
	c.streamSocket.Runner = ctx.Runner
	c.context = &ctx
	go executor.Run()
}

func (c *Conn) syncEvents() {
	c.context.Runner.Call(func() {})
}

func (c *Conn) closeForTest() {
	c.context.Runner.Call(func() { _ = c.Close() })
	c.context.Runner.Close()
}

func (c *Conn) startConnect(ctx context.Context) <-chan error {
	c.startTestRunner()
	done := make(chan error, 1)
	c.context.Runner.Call(func() {
		if rv := c.Connect(ctx, func(err error) { done <- err }); rv != base.ERR_IO_PENDING {
			done <- rv
		}
	})
	return done
}

func (c *Conn) connectForTest(ctx context.Context) error {
	err := <-c.startConnect(ctx)
	c.syncEvents()
	return err
}

func (c *Conn) await(start func(func(int, error)) (int, error)) (int, error) {
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	c.context.Runner.PostTask(func() {
		n, rv := start(func(n int, err error) { done <- result{n, err} })
		if rv != base.ERR_IO_PENDING {
			done <- result{n, rv}
		}
	})
	r := <-done
	c.syncEvents()
	return r.n, r.err
}

func (c *Conn) Read(b []byte) (int, error) {
	return c.await(func(done func(int, error)) (int, error) { return c.ReadAsync(b, done) })
}

func (c *Conn) Write(b []byte) (int, error) {
	return c.await(func(done func(int, error)) (int, error) { return c.WriteAsync(b, done) })
}

func (c *Conn) CloseWrite() error {
	_, err := c.await(func(done func(int, error)) (int, error) { return 0, c.CloseWriteAsync(done) })
	return err
}

// These helpers reproduce the proxy connect-job inputs in socket-level tests.
func (c *ClientContext) testSocketConfig(requireHTTP11 bool) SocketConfig {
	cfg := SocketConfig{
		DisableCertVerificationNetworkFetches: true,
		ALPNProtos:                            []string{"h2", "http/1.1"},
		ApplicationSettings:                   map[string][]byte{"h2": {}},
	}
	if requireHTTP11 {
		cfg.ALPNProtos = []string{"http/1.1"}
	}
	if c.ShouldAdvertiseTrustAnchorIDs() {
		cfg.TrustAnchorIDs = bytes.Clone(c.SelectAllTrustAnchorIDs())
	}
	cfg.ServerPaddingToRequest = c.RequestServerPadding()
	return cfg
}

func (c *ClientContext) Connect(ctx context.Context, conn net.Conn, serverName string, port int) (*Conn, error) {
	return c.ConnectWithHTTP11(ctx, conn, serverName, port, false)
}

func (c *ClientContext) ConnectWithHTTP11(ctx context.Context, conn net.Conn, serverName string, port int, requireHTTP11 bool) (*Conn, error) {
	s := c.CreateSSLClientSocket(&base.HostStream{Conn: conn}, base.HostPortPair{Host: serverName, Port: uint16(port)}, c.testSocketConfig(requireHTTP11))
	if err := s.connectForTest(ctx); err != nil {
		s.closeForTest()
		return nil, err
	}
	return s, nil
}

type closeCountingTransport struct {
	net.Conn
	closes int
}

func (c *closeCountingTransport) Close() error {
	c.closes++
	return c.Conn.Close()
}

func TestSSLClientSocketTransportBeforeBIO(t *testing.T) {
	ctx := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache())
	raw, peer := net.Pipe()
	transport := &closeCountingTransport{Conn: raw}
	defer raw.Close()
	defer peer.Close()
	s := newSSLClientSocket(ctx, &base.HostStream{Conn: transport}, base.HostPortPair{Host: "bad\x00.test", Port: 443}, ctx.testSocketConfig(false))
	if s.transportAdapter != nil || s.LocalAddr() != transport.LocalAddr() || s.RemoteAddr() != transport.RemoteAddr() {
		t.Fatal("transport must be accessible before binding the BIO")
	}
	if _, err := s.init(context.Background(), clientSSLContext); err != base.ERR_UNEXPECTED || s.transportAdapter != nil {
		t.Fatalf("Init with invalid SNI: err=%v bio=%v", err, s.transportAdapter)
	}
	if s.Close() != nil || s.Close() != nil || transport.closes != 1 {
		t.Fatal("failed Init must release the original transport exactly once")
	}
}

type lookupTransport struct {
	net.Conn
	peerAddress func() net.Addr
}

func (s lookupTransport) RemoteAddr() net.Addr { return s.peerAddress() }

func TestSSLClientSocketBindsBIOAfterSessionLookup(t *testing.T) {
	ctx := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache())
	var s *Conn
	raw := &lookupTransport{peerAddress: func() net.Addr {
		if s.transportAdapter != nil || ctx.sslClientSessionCache.lookupsSinceFlush != 1 {
			t.Fatal("peer IP must be obtained between cache lookups and before BIO setup")
		}
		return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
	}}
	s = newSSLClientSocket(ctx, &base.HostStream{Conn: raw}, base.HostPortPair{Host: "proxy.test", Port: 443}, ctx.testSocketConfig(false))
	if _, err := s.init(context.Background(), clientSSLContext); err != nil {
		t.Fatal(err)
	}
	if ctx.sslClientSessionCache.lookupsSinceFlush != 2 || s.transportAdapter == nil || s.transportAdapter.socket != s.streamSocket || s.transportAdapter.socket.Conn != raw || s.transportAdapter.delegate != s {
		t.Fatal("BIO must borrow the original transport after both cache lookups")
	}
}

func TestSSLClientSocketInit(t *testing.T) {
	ctx := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache())
	for _, name := range []string{"", "proxy\x00.test", strings.Repeat("a", 256)} {
		s := newSSLClientSocket(ctx, nil, base.HostPortPair{Host: name, Port: 443}, ctx.testSocketConfig(false))
		if _, err := s.init(context.Background(), clientSSLContext); err != base.ERR_UNEXPECTED || ctx.sslClientSessionCache.lookupsSinceFlush != 0 {
			t.Fatalf("bad SNI %q: err=%v lookups=%d", name, err, ctx.sslClientSessionCache.lookupsSinceFlush)
		}
	}
	for _, tc := range []struct{ host, sni string }{
		{"proxy.test", "proxy.test"},
		{"%31.2.3.4", "%31.2.3.4"},
		{"127.0.0.1", ""},
		{"127.1", ""},
		{"0x7f000001", ""},
		{"2001:db8::1", ""},
	} {
		cfg := ctx.tlsConfig(nil, tc.host, 443, false)
		if cfg.ssl.ServerName() != tc.sni {
			t.Fatalf("SNI for %q = %q, want %q", tc.host, cfg.ssl.ServerName(), tc.sni)
		}
	}
	if got := serializeNextProtos(ctx.testSocketConfig(true).ALPNProtos); string(got) != "\x08http/1.1" {
		t.Fatalf("forced HTTP/1.1 ALPN = %x", got)
	}
	if got := serializeNextProtos(ctx.testSocketConfig(false).ALPNProtos); string(got) != "\x02h2\x08http/1.1" {
		t.Fatalf("normal ALPN = %x", got)
	}
	ctx = NewClientContext(nil, nil, NewClientSessionCache())
	ctx.trustAnchorIDs = []byte{}
	if ctx.tlsConfig(nil, "proxy.test", 443, false).RequestedTrustAnchors != nil ||
		GetQUICSSLConfig(&testSSLConfigService{config: ctx.ContextConfig}, base.EchOpportunistic, nil).TrustAnchorIDs != nil {
		t.Fatal("empty trust anchor set was advertised")
	}
	ctx.trustAnchorIDs = []byte{2, 9}
	s := newSSLClientSocket(ctx, nil, base.HostPortPair{Host: "proxy.test", Port: 443}, ctx.testSocketConfig(false))
	if _, err := s.init(context.Background(), clientSSLContext); err != base.ERR_UNEXPECTED {
		t.Fatalf("truncated trust anchor IDs: %v", err)
	}
}

// tlsFixture retains the exact SSL and SSL_CONFIG produced by Init. Tests
// may observe verification and tickets before starting the socket handshake.
type tlsFixture struct {
	*bssl.Config
	*Conn
}

func (c *ClientContext) tlsConfig(conn net.Conn, serverName string, port int, requireHTTP11 bool) *tlsFixture {
	return c.tlsConfigWithContext(conn, serverName, port, requireHTTP11, clientSSLContext)
}

func (c *ClientContext) observeTestTickets(conn net.Conn, observe func(*bssl.Session)) *tlsFixture {
	defaults := *clientSSLContext
	defaults.NewSessionCallback = func(tls *bssl.Conn, session *bssl.Session) {
		clientSSLContext.NewSessionCallback(tls, session)
		observe(session)
	}
	return c.tlsConfigWithContext(conn, "proxy.example", 443, false, &defaults)
}

func (c *ClientContext) tlsConfigWithContext(conn net.Conn, serverName string, port int, requireHTTP11 bool, defaults *bssl.Context) *tlsFixture {
	var socket *base.HostStream
	if conn != nil {
		socket = &base.HostStream{Conn: conn}
	}
	s := newSSLClientSocket(c, socket, base.HostPortPair{Host: serverName, Port: uint16(port)}, c.testSocketConfig(requireHTTP11))
	cfg, err := s.init(context.Background(), defaults)
	if err != nil {
		panic(err)
	}
	return &tlsFixture{Config: cfg, Conn: s}
}

func newSocket(t *testing.T, conn net.Conn) *Conn {
	c := newSSLClientSocket(new(ClientContext), &base.HostStream{Conn: conn}, base.HostPortPair{}, SocketConfig{})
	c.transportAdapter = newSocketBIOAdapter(c.streamSocket, c)
	c.startTestRunner()
	t.Cleanup(c.context.Runner.Close)
	return c
}

// The handshake uses an ordinary TCP socket. Afterwards the test takes
// complete encrypted records from that same socket and controls when they
// become synchronously readable, independently of TCP segmentation.
type readyTransport struct {
	net.Conn
	mu      sync.Mutex
	control bool
	eof     bool
	data    []byte
	waiting chan func(error)
}

func (r *readyTransport) IsConnected() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.eof || len(r.data) != 0
}

func (r *readyTransport) IsConnectedAndIdle() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !r.eof && len(r.data) == 0
}

func (r *readyTransport) ReadIfReady(b []byte, ready func(error)) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.control {
		return 0, base.ERR_READ_IF_READY_NOT_IMPLEMENTED
	}
	if len(r.data) == 0 {
		if r.eof {
			return 0, io.EOF
		}
		r.waiting <- ready
		return 0, nil
	}
	n := copy(b, r.data)
	r.data = r.data[n:]
	return n, nil
}

func (r *readyTransport) set(control bool, data []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.control = control
	r.data = data
}

func (r *readyTransport) finish(data []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.control, r.eof, r.data = true, true, data
}

func TestSSLClientSocketConnectionState(t *testing.T) {
	raw := &readyTransport{Conn: scriptedTransport()}
	c := newSocket(t, raw)
	check := func(stage string, connected, idle bool) {
		t.Helper()
		if got, gotIdle := c.IsConnected(), c.IsConnectedAndIdle(); got != connected || gotIdle != idle {
			t.Fatalf("%s: connected=%t idle=%t, want %t %t", stage, got, gotIdle, connected, idle)
		}
	}
	check("before handshake", false, false)
	c.completedConnect = true
	check("connected", true, true)
	raw.set(true, []byte{1, 2})
	check("readable transport", true, false)
	var buf [1]byte
	if n, err := c.transportAdapter.Read(buf[:]); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	check("unread ciphertext", true, false)
	if n, err := c.transportAdapter.Read(buf[:]); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	check("drained ciphertext", true, true)
	raw.finish(nil)
	check("transport disconnected", false, false)
	c.userReadBuf = buf[:]
	check("pending Read", true, false)
	c.userReadBuf = nil
	c.userWriteBuf = buf[:]
	check("pending Write", true, false)
	_ = c.Close()
	check("disconnected", false, false)
}

func TestSSLClientSocketObservedTransportState(t *testing.T) {
	raw := scriptedTransport()
	c := newSocket(t, raw)
	defer c.Close()
	c.completedConnect = true
	c.transportAdapter.readError, c.transportAdapter.writeError = os.ErrDeadlineExceeded, os.ErrDeadlineExceeded
	if c.IsConnected() || c.IsConnectedAndIdle() {
		t.Fatal("transport error treated as idle")
	}
	c.transportAdapter.readError, c.transportAdapter.writeError = nil, nil
	if n, err := c.transportAdapter.Write([]byte{1}); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	write := waitSocketEvent(t, raw.writes)
	if !c.IsConnected() || !c.IsConnectedAndIdle() {
		t.Fatal("BIO flushing ciphertext counted as a pending user write")
	}
	write.complete(0, io.ErrClosedPipe)
	c.syncEvents()
	if c.IsConnected() || c.IsConnectedAndIdle() {
		t.Fatal("transport write error ignored")
	}
	c.transportAdapter.writeError, c.transportAdapter.readError = nil, io.EOF
	if c.IsConnected() || c.IsConnectedAndIdle() {
		t.Fatal("transport EOF ignored")
	}
}

type heldWriteTransport struct {
	*readyTransport
	writes    chan pendingSocketWrite
	writeErr  error
	writeSize int
}

func (r *heldWriteTransport) WriteAsync(p []byte, done func(int, error)) (int, error) {
	r.writeSize = len(p)
	if r.writeErr != nil {
		return 0, r.writeErr
	}
	if r.writes == nil {
		return r.Conn.Write(p)
	}
	r.writes <- pendingSocketWrite{p, done}
	return 0, nil
}

// SSLClientSocketImpl::DoPayloadWrite returns the mapped error alone on
// failure. A single record can fit in the BIO before a failure surfaces.
// Neither Write nor DoWriteCallback marks the socket used on error.
func TestFirstWriteUsageReference(t *testing.T) {
	referenceDir(t)
	keys := generateCertificate(t, false)
	server := launchServer(t, keys, serverSetup{13, bssl.GroupX25519, "0x1301", "h2", "coalesce,abort", 4})
	for _, pending := range []bool{false, true} {
		for _, size := range []int{1, 32768} {
			client := testClientContext(t, keys.roots)
			raw := &heldWriteTransport{readyTransport: &readyTransport{Conn: server.dial(t), waiting: make(chan func(error), 1)}}
			c := client.tlsConfig(raw, "proxy.example", 443, false).Conn
			if err := c.connectWithoutAutomaticPeek(); err != nil {
				t.Fatal(err)
			}
			// Drain both peer records below TLS without counting a user read.
			readTLSRecord(t, raw)
			readTLSRecord(t, raw)
			raw.set(true, nil)
			if pending {
				raw.writes = make(chan pendingSocketWrite, 1)
			} else {
				raw.writeErr = base.ERR_CONNECTION_RESET
			}
			done := make(chan error, 1)
			var n int
			go func() {
				var err error
				n, err = c.Write(make([]byte, size))
				done <- err
			}()
			if pending {
				waitSocketEvent(t, raw.writes).complete(0, base.ERR_CONNECTION_RESET)
			}
			err := waitSocketEvent(t, done)
			used := c.WasEverUsed()
			c.closeForTest()
			if size == 1 {
				if n != size || err != nil || !used {
					t.Fatalf("queued write, pending=%v: %d, %v, used=%v", pending, n, err, used)
				}
			} else if raw.writeSize != 16384+22 || n != 0 || err != base.ERR_CONNECTION_RESET || used {
				t.Fatalf("failed write, pending=%v: record=%d, result=%d, %v, used=%v", pending, raw.writeSize, n, err, used)
			}
		}
	}
	if err := server.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

// RetryAllOperations retries both operations, then invokes the read
// callback first. A disconnect there invalidates the write callback.
func TestReadIfReadyOnWriteReference(t *testing.T) {
	referenceDir(t)
	keys := generateCertificate(t, false)
	server := launchServer(t, keys, serverSetup{13, bssl.GroupX25519, "0x1301", "h2", "coalesce,abort", 2})
	for _, disconnect := range []bool{false, true} {
		client := testClientContext(t, keys.roots)
		raw := &heldWriteTransport{readyTransport: &readyTransport{Conn: server.dial(t), waiting: make(chan func(error), 1)}}
		c := client.tlsConfig(raw, "proxy.example", 443, false).Conn
		if err := c.connectWithoutAutomaticPeek(); err != nil {
			t.Fatal(err)
		}
		var payload [14]byte
		if _, err := io.ReadFull(c, payload[:]); err != nil {
			t.Fatal(err)
		}
		raw.set(true, nil)
		raw.writes = make(chan pendingSocketWrite, 1)
		var order string
		ready := func(n int, err error) {
			order += "r"
			if n != 0 || err != nil || c.userReadCallback != nil || c.userWriteCallback == nil {
				t.Errorf("callback lifetime during ReadIfReady: %v", err)
			}
			if n, err := c.ReadIfReady(payload[:], func(int, error) { t.Error("canceled callback ran") }); n != 0 || err != base.ERR_IO_PENDING {
				t.Errorf("rearm = %d, %v", n, err)
			}
			if disconnect {
				_ = c.Close()
			}
		}
		if n, err := c.ReadIfReady(payload[:], ready); n != 0 || err != base.ERR_IO_PENDING {
			t.Fatal(n, err)
		}
		wake := waitSocketEvent(t, raw.waiting)
		onWrite := func(n int, err error) {
			order += "w"
			if n != defaultOpenSSLBufferSize || err != nil || c.userWriteCallback != nil {
				t.Errorf("write = %d, %v", n, err)
			}
			if n, err := c.WriteAsync([]byte{'a'}, nil); n != 1 || err != nil {
				t.Errorf("reentrant Write = %d, %v", n, err)
			}
			_ = c.Close()
		}
		if _, rv := c.WriteAsync(make([]byte, defaultOpenSSLBufferSize), onWrite); rv != base.ERR_IO_PENDING {
			t.Fatal(rv)
		}
		first := waitSocketEvent(t, raw.writes)
		first.complete(len(first.data), nil)
		c.syncEvents()
		want := "rw"
		if disconnect {
			want = "r"
		}
		if order != want {
			t.Fatalf("callbacks %q, want %q", order, want)
		}
		waitSocketEvent(t, raw.writes).complete(0, io.ErrClosedPipe)
		wake(io.EOF)
		c.closeForTest()
	}
	if err := server.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestDisconnectPendingTLSReference(t *testing.T) {
	referenceDir(t)
	keys := generateCertificate(t, false)
	server := launchServer(t, keys, serverSetup{13, bssl.GroupX25519, "0x1301", "h2", "coalesce,abort", 2})
	for _, timeout := range []bool{false, true} {
		client := testClientContext(t, keys.roots)
		raw := &heldWriteTransport{readyTransport: &readyTransport{Conn: server.dial(t), waiting: make(chan func(error), 1)}}
		c := client.tlsConfig(raw, "proxy.example", 443, false).Conn
		if err := c.connectWithoutAutomaticPeek(); err != nil {
			t.Fatal(err)
		}
		var buf [14]byte
		if _, err := io.ReadFull(c, buf[:]); err != nil {
			t.Fatal(err)
		}
		raw.set(true, nil)
		raw.writes = make(chan pendingSocketWrite, 1)
		readFailed := false
		onRead := func(n int, err error) {
			if c.disconnected || !timeout || n != 0 || err != os.ErrDeadlineExceeded {
				t.Errorf("unexpected read completion %d, %v, closed=%v", n, err, c.disconnected)
			}
			readFailed = true
		}
		if _, err := c.ReadAsync(buf[:], onRead); err != base.ERR_IO_PENDING {
			t.Fatal(err)
		}
		wake := waitSocketEvent(t, raw.waiting)
		input := bytes.Repeat([]byte{0x36}, 4*16384+1)
		written := -1
		onWrite := func(n int, err error) {
			if written != -1 || !timeout || err != os.ErrDeadlineExceeded {
				t.Errorf("unexpected write completion %d, %v", n, err)
			}
			written = n
		}
		if _, err := c.WriteAsync(input, onWrite); err != base.ERR_IO_PENDING {
			t.Fatal(err)
		}
		first := waitSocketEvent(t, raw.writes)
		snapshot := bytes.Clone(first.data)
		if timeout {
			first.complete(1, os.ErrDeadlineExceeded)
			c.syncEvents()
			if !readFailed || written != 0 || len(snapshot) != 16384+22 {
				t.Fatalf("read failed=%v, write result %d, record size %d", readFailed, written, len(snapshot))
			}
		}
		c.context.Runner.Call(func() { _ = c.Close() })
		if !timeout {
			// Plaintext can be reused immediately. The host still owns the sealed record.
			for i := range input {
				input[i] = 0
			}
			if len(snapshot) != 16384+22 || !bytes.Equal(snapshot, first.data) {
				t.Fatal("close invalidated the pending transport write")
			}
			first.complete(1, io.ErrClosedPipe)
		}
		wake(io.EOF)
		c.closeForTest()
		if len(raw.writes) != 0 || c.transportAdapter.writeBuffer != nil || c.transportAdapter.readBuffer != nil {
			t.Fatal("disconnected socket retained or resubmitted ciphertext")
		}
	}
	if err := server.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

func readTLSRecord(t *testing.T, raw net.Conn) []byte {
	t.Helper()
	record := readRawTLSRecord(t, raw)
	if record[0] != 23 {
		t.Fatalf("expected encrypted TLS 1.3 record, got %x", record[:5])
	}
	return record
}

func readRawTLSRecord(t *testing.T, raw net.Conn) []byte {
	t.Helper()
	header := make([]byte, 5)
	if _, err := io.ReadFull(raw, header); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, binary.BigEndian.Uint16(header[3:]))
	if _, err := io.ReadFull(raw, payload); err != nil {
		t.Fatal(err)
	}
	return append(header, payload...)
}

func TestPostedPeekOrderReference(t *testing.T) {
	referenceDir(t)
	keys := generateCertificate(t, false)
	cases := []string{"buffered_first", "ready_first", "pending_read", "pending_ready", "cancel_ready", "posted_first", "deferred_eof", "wrapped_eof", "close_pending"}
	server := launchServer(t, keys, serverSetup{13, bssl.GroupX25519, "0x1301", "http/1.1", "coalesce", len(cases)})
	for _, mode := range cases {
		t.Run(mode, func(t *testing.T) {
			client := testClientContext(t, keys.roots)
			// The test pauses the network sequence while reading the two
			// peer records below TLS. Write synchronously so a queued
			// ClientHello completion cannot hold back the client's Finished.
			raw := &heldWriteTransport{readyTransport: &readyTransport{Conn: server.dial(t), waiting: make(chan func(error), 1)}}
			conn := client.CreateSSLClientSocket(&base.HostStream{Conn: raw}, base.HostPortPair{Host: "proxy.example", Port: 443}, client.testSocketConfig(false))
			executor := chromium.NewSingleThreadTaskExecutor()
			go executor.Run()
			client.Runner = executor.TaskRunner()
			conn.streamSocket.Runner = client.Runner
			defer conn.closeForTest()
			// Hold the actual handshake callback until the first application
			// operation would return control to the network sequence.
			connected, resume := make(chan error, 1), make(chan struct{})
			var release sync.Once
			yield := func() {
				release.Do(func() { close(resume) })
				client.Runner.Call(func() {})
			}
			defer yield()
			onConnect := func(err error) {
				connected <- err
				<-resume
			}
			client.Runner.PostTask(func() {
				if err := conn.Connect(context.Background(), onConnect); err != base.ERR_IO_PENDING {
					onConnect(err)
				}
			})
			if err := waitSocketEvent(t, connected); err != nil {
				t.Fatal(err)
			}
			if conn.peekComplete || conn.transportAdapter.readResult == int(base.ERR_IO_PENDING) {
				t.Fatal("TLS peek ran before the nested proxy callback")
			}
			first, second := readTLSRecord(t, raw), readTLSRecord(t, raw)
			raw.set(true, nil)
			var buf [64]byte
			ready := make(chan error, 1)
			callback := func(_ int, err error) { ready <- err }
			syncRead := mode == "buffered_first" || mode == "ready_first"
			if mode == "wrapped_eof" {
				// The first SSL_read succeeds. The second has a partial header
				// and waits, so only the plaintext prefix may be returned now.
				raw.set(true, bytes.Join([][]byte{first, second[:3]}, nil))
				if n, err := conn.ReadIfReady(buf[:], callback); n != 10 || err != nil || conn.pendingReadError != nil {
					t.Fatalf("received %d, %v, deferred %v", n, err, conn.pendingReadError)
				}
				notify := waitSocketEvent(t, raw.waiting)
				yield()
				notify(&net.OpError{Op: "read", Net: "tcp", Err: io.ErrUnexpectedEOF})
				yield()
				if n, err := conn.Read(buf[:]); n != 0 || err != io.EOF || len(ready) != 0 {
					t.Errorf("wrapped transport close: %d %v, callbacks %d", n, err, len(ready))
				}
				if err := conn.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				_ = readTLSRecord(t, raw)
				return
			}
			if mode == "deferred_eof" {
				yield()
				if err := conn.CloseWrite(); err != nil {
					t.Fatal(err)
				}
				eof := readTLSRecord(t, raw)
				raw.set(true, bytes.Join([][]byte{first, second, eof}, nil))
				waitSocketEvent(t, raw.waiting)(nil)
				yield()
				n, err := conn.Read(buf[:])
				if n != 14 || err != nil || string(buf[10:14]) != "next" || conn.pendingReadError != io.EOF {
					t.Fatalf("received %d, %v, deferred %v", n, err, conn.pendingReadError)
				}
				if n, err := conn.Read(buf[:]); n != 0 || err != io.EOF || conn.pendingReadError != nil {
					t.Fatalf("deferred EOF: %d %v", n, err)
				}
				return
			}
			var n int
			var err error
			switch mode {
			case "buffered_first":
				buf := new(socketBuffer)
				conn.transportAdapter.readBuffer = buf[:]
				conn.transportAdapter.handleSocketReadResult(copy(buf[:], first), nil)
			case "ready_first":
				raw.set(true, first)
			case "posted_first":
				raw.set(true, first)
				yield()
			case "pending_read":
				done := make(chan struct{})
				if _, rv := conn.ReadAsync(buf[:], func(got int, rv error) { n, err = got, rv; close(done) }); rv != base.ERR_IO_PENDING {
					t.Fatal(rv)
				}
				notify := waitSocketEvent(t, raw.waiting)
				yield()
				if !conn.IsConnected() || conn.IsConnectedAndIdle() {
					t.Fatal("Read lost its pending buffer")
				}
				raw.set(true, first)
				notify(nil)
				waitSocketEvent(t, done)
			case "pending_ready", "cancel_ready", "close_pending":
				canceled := make(chan error, 1)
				firstCallback := callback
				if mode == "cancel_ready" {
					firstCallback = func(_ int, err error) { canceled <- err }
				}
				scratch := bytes.Repeat([]byte{0xfa}, 64)
				if got, err := conn.ReadIfReady(scratch, firstCallback); got != 0 || err != base.ERR_IO_PENDING {
					t.Fatalf("ReadIfReady: %d %v", got, err)
				}
				notify := waitSocketEvent(t, raw.waiting)
				yield()
				if !conn.IsConnected() || !conn.IsConnectedAndIdle() {
					t.Fatal("ReadIfReady callback counted as a pending user buffer")
				}
				if mode == "close_pending" {
					if err := conn.CloseWrite(); err != nil {
						t.Fatal(err)
					}
					_ = readTLSRecord(t, raw)
					pending := conn.userReadCallback
					_ = conn.Close()
					if conn.IsConnected() || conn.IsConnectedAndIdle() {
						t.Fatal("closed TLS socket reported connected")
					}
					notify(nil)
					yield()
					retained := conn.userReadCallback != nil
					if pending == nil || retained || len(ready) != 0 {
						t.Fatal("Disconnect must clear a pending ReadIfReady callback without running it")
					}
					return
				}
				if mode == "cancel_ready" {
					if err := conn.CancelReadIfReady(); err != nil {
						t.Fatal(err)
					}
					if got, err := conn.ReadIfReady(scratch, callback); got != 0 || err != base.ERR_IO_PENDING {
						t.Fatalf("rearm: %d %v", got, err)
					}
				}
				raw.set(true, first)
				notify(nil)
				if err := waitSocketEvent(t, ready); err != nil {
					t.Fatal(err)
				}
				if len(canceled) != 0 || len(raw.waiting) != 0 || !bytes.Equal(scratch, bytes.Repeat([]byte{0xfa}, 64)) {
					t.Fatal("readiness callback retained the caller buffer, repeated the socket read, or signaled a canceled operation")
				}
			}
			if mode != "pending_read" {
				n, err = conn.ReadIfReady(buf[:], callback)
			}
			if n != 10 || err != nil {
				t.Fatalf("first record: %d %v", n, err)
			}
			checkMetadata(t, buf[:n], bssl.TLS13, 0x1301, bssl.GroupX25519, false, false, false, false)
			if conn.peekComplete == syncRead {
				t.Fatalf("after first read: peek complete=%v, synchronous=%v", conn.peekComplete, syncRead)
			}
			// Returning from the callback only runs the posted task if
			// the first SSL_read never yielded to a pending operation.
			yield()
			if syncRead {
				notify := waitSocketEvent(t, raw.waiting)
				raw.set(true, second)
				notify(nil)
				yield()
				if !conn.peekComplete || conn.transportAdapter.hasPendingReadData() {
					t.Fatal("post-handshake peek did not consume the second ciphertext")
				}
				if !conn.IsConnectedAndIdle() {
					t.Fatal("SSL_peek plaintext counted as transport data")
				}
			} else {
				raw.set(true, second)
				if conn.IsConnectedAndIdle() {
					t.Fatal("socket ignored readable transport")
				}
				conn.ObserveIdleTransport()
				if conn.transportAdapter.hasPendingReadData() || !bytes.Equal(raw.data, second) {
					t.Fatal("idle probe read from a transport with its own state check")
				}
			}
			n, err = conn.Read(buf[:])
			if n != 4 || err != nil || string(buf[:n]) != "next" {
				t.Fatalf("lost second plaintext: %q %v", buf[:n], err)
			}
			if len(ready) != 0 {
				t.Fatal("unexpected readiness callback for a synchronous read")
			}
			raw.set(false, nil)
			if err := conn.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Read(buf[:]); err != io.EOF {
				t.Fatal(err)
			}
		})
	}
	if err := server.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestObserveIdleTransportReference(t *testing.T) {
	referenceDir(t)
	keys := generateCertificate(t, false)
	modes := []string{"before_peek", "after_peek", "pending_read", "pending_ready"}
	server := launchServer(t, keys, serverSetup{13, bssl.GroupX25519, "0x1301", "http/1.1", "coalesce", len(modes)})
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			client := testClientContext(t, keys.roots)
			raw := &readyTransport{Conn: server.dial(t), waiting: make(chan func(error), 1)}
			// Expose transport readiness without synchronous idle checks.
			conn := client.tlsConfig(struct {
				net.Conn
				base.ReadIfReadySocket
			}{raw, raw}, "proxy.example", 443, false).Conn
			if err := conn.connectWithoutAutomaticPeek(); err != nil {
				t.Fatal(err)
			}
			defer conn.closeForTest()
			first, second := readTLSRecord(t, raw), readTLSRecord(t, raw)
			if mode == "before_peek" {
				raw.set(true, nil)
				conn.context.Runner.Call(conn.ObserveIdleTransport)
				if len(raw.waiting) != 0 {
					t.Fatal("idle probe raced the posted DoPeek task")
				}
				conn.context.Runner.Call(conn.postHandshakePeek)
				notify := waitSocketEvent(t, raw.waiting)
				raw.set(true, first)
				notify(nil)
			} else {
				raw.set(true, first)
				conn.context.Runner.Call(conn.postHandshakePeek)
				conn.context.Runner.Call(conn.ObserveIdleTransport)
			}
			notify := waitSocketEvent(t, raw.waiting)
			if !conn.IsConnectedAndIdle() || !conn.peekComplete || conn.WasEverUsed() {
				t.Fatal("SSL_peek consumed application data or blocked reuse")
			}
			deliver := func() {
				raw.set(true, second)
				notify(nil)
				conn.syncEvents()
			}
			var payload [14]byte
			switch mode {
			case "before_peek", "after_peek":
				deliver()
				if conn.IsConnectedAndIdle() || conn.transportAdapter.readResult != 1 || conn.WasEverUsed() {
					t.Fatal("expected one byte of unconsumed ciphertext")
				}
				if _, err := io.ReadFull(conn, payload[:]); err != nil {
					t.Fatal(err)
				}
			case "pending_read":
				done := make(chan error, 1)
				go func() {
					_, err := io.ReadFull(conn, payload[:])
					done <- err
				}()
				deliver()
				if err := waitSocketEvent(t, done); err != nil {
					t.Fatal(err)
				}
			case "pending_ready":
				if _, err := io.ReadFull(conn, payload[:10]); err != nil {
					t.Fatal(err)
				}
				ready := make(chan error, 1)
				if n, err := conn.ReadIfReady(payload[10:], func(_ int, err error) { ready <- err }); n != 0 || err != base.ERR_IO_PENDING {
					t.Fatalf("ReadIfReady %d, %v", n, err)
				}
				deliver()
				if err := waitSocketEvent(t, ready); err != nil {
					t.Fatal(err)
				}
				if _, err := io.ReadFull(conn, payload[10:]); err != nil {
					t.Fatal(err)
				}
			}
			checkMetadata(t, payload[:10], bssl.TLS13, 0x1301, bssl.GroupX25519, false, false, false, false)
			if string(payload[10:]) != "next" || !conn.WasEverUsed() || len(raw.waiting) != 0 {
				t.Fatal("lost payload or rearmed the probe after reuse")
			}
			raw.set(false, nil)
			if err := conn.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Read(payload[:]); err != io.EOF {
				t.Fatal(err)
			}
		})
	}
	if err := server.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

// Begin the second half of Connect with a preconfigured test SSL.
func (c *Conn) connectAndWait(ctx context.Context) error {
	c.startTestRunner()
	done := make(chan error, 1)
	c.context.Runner.Call(func() {
		c.userConnectCallback = func(err error) { done <- err }
		c.stopWatching = c.context.Runner.WatchCancellation(ctx, c.doConnectCallback)
		c.ssl.SetConnectState()
		c.nextHandshakeState = stateHandshake
		c.onHandshakeIOComplete(nil)
	})
	err := <-done
	c.syncEvents()
	return err
}

// These socket tests drive the posted task and each transport callback in
// a controlled order, just as the Chromium test fixture does.
func (c *Conn) connectWithoutAutomaticPeek() error {
	c.sslConfig.disablePostHandshakePeekForTesting = true
	err := c.connectAndWait(context.Background())
	c.context.Runner.Call(func() { c.sslConfig.disablePostHandshakePeekForTesting = false })
	return err
}

func TestSocketUsageAndNextProto(t *testing.T) {
	for proto, want := range map[string]string{"": "", "h2": "h2", "http/1.1": "http/1.1", "quic": "quic", "hq": "quic", "h3": "", "H2": ""} {
		if got := nextProtoFromString(proto); got != want {
			t.Errorf("nextProtoFromString(%q)=%q want %q", proto, got, want)
		}
	}
	for _, write := range []bool{false, true} {
		c := newSocket(t, nil)
		done := func(int, error) {}
		c.userReadCallback, c.userWriteCallback = done, done
		c.doReadCallback(0, io.EOF)
		c.doWriteCallback(0, io.ErrClosedPipe)
		if c.WasEverUsed() {
			t.Fatal("zero-byte completions counted as traffic")
		}
		if write {
			c.userWriteCallback = done
			c.doWriteCallback(5, nil)
		} else {
			c.userReadCallback = done
			c.doReadCallback(2, nil)
		}
		if !c.WasEverUsed() {
			t.Fatalf("write=%t: completed data lost", write)
		}
	}
}

func TestConnectJobSuppliesSSLConfig(t *testing.T) {
	c := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache())
	cfg := c.testSocketConfig(false)
	if !c.ShouldAdvertiseTrustAnchorIDs() || len(cfg.TrustAnchorIDs) == 0 {
		t.Fatal("missing trust anchor IDs")
	}
	cfg.TrustAnchorIDs[0] ^= 1
	if bytes.Equal(c.SelectAllTrustAnchorIDs(), cfg.TrustAnchorIDs) {
		t.Fatal("socket changed the configuration service")
	}
	cfg.TrustAnchorIDs = nil
	server := base.HostPortPair{Host: "proxy.example", Port: 443}
	s := newSSLClientSocket(c, nil, server, cfg)
	tls, err := s.init(context.Background(), clientSSLContext)
	if err != nil || tls.RequestedTrustAnchors != nil {
		t.Fatal("socket reselected trust anchors", err)
	}
	c.versionMin = bssl.TLS13
	c.versionMax = bssl.TLS13
	tls, err = newSSLClientSocket(c, nil, server, cfg).init(context.Background(), clientSSLContext)
	if err != nil || tls.MinVersion != bssl.TLS13 || tls.MaxVersion != bssl.TLS13 {
		t.Fatal("ignored version bounds", err)
	}
	c.versionMin = 0x0302
	if _, err := newSSLClientSocket(c, nil, server, cfg).init(context.Background(), clientSSLContext); err != base.ERR_UNEXPECTED {
		t.Fatalf("unsafe TLS minimum: %v", err)
	}
	c.versionMin = bssl.TLS12
	c.versionMax = 0x7777
	if _, err := newSSLClientSocket(c, nil, server, cfg).init(context.Background(), clientSSLContext); err != base.ERR_UNEXPECTED {
		t.Fatalf("invalid TLS maximum: %v", err)
	}
}

func TestTCPSharedSSLContext(t *testing.T) {
	client := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache())
	first := client.tlsConfig(nil, "one.example", 443, false)
	first.Groups[0] = 0
	first.KeyShares[0] = 0
	first.VerifySigAlgs[0] = 0
	first.ssl.ClearMode(bssl.SSL_MODE_ENABLE_FALSE_START)
	first.RequestedTrustAnchors[0] = 0
	next := client.tlsConfig(nil, "two.example", 443, false)
	if next.ssl.ServerName() != "two.example" || first.ssl.ServerName() != "one.example" || next.Groups[0] != bssl.GroupX25519MLKEM768 ||
		next.KeyShares[0] != bssl.GroupX25519MLKEM768 || next.VerifySigAlgs[0] != bssl.SignMLDSA44 ||
		next.ssl.GetMode()&bssl.SSL_MODE_ENABLE_FALSE_START == 0 || clientSSLContext.CertCompression[0].ID != bssl.CertCompressionBrotli || next.RequestedTrustAnchors[0] == 0 {
		t.Fatal("a socket mutated the shared SSL context")
	}
	if clientSSLContext.CustomVerifyCallback == nil || clientSSLContext.NewSessionCallback == nil ||
		getClientSocketFromSSL(first.ssl) != first.Conn || getClientSocketFromSSL(next.ssl) != next.Conn ||
		clientSSLContext.GetMode()&bssl.SSL_MODE_ENABLE_FALSE_START != 0 || len(clientSSLContext.VerifySigAlgs) != 0 {
		t.Fatal("socket callbacks or settings leaked into the shared context")
	}
}

func TestCanceledConnectSkipsSessionCache(t *testing.T) {
	client := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	raw := new(helloSocket)
	_, err := client.Connect(ctx, peerWithAddr{Conn: raw}, "proxy.example", 443)
	if err != context.Canceled || client.sslClientSessionCache.lookupsSinceFlush != 0 || raw.output.Len() != 0 {
		t.Fatalf("cancelled connect: err=%v lookups=%d bytes=%d", err, client.sslClientSessionCache.lookupsSinceFlush, raw.output.Len())
	}
}

func BenchmarkSSLClientSocketInit(b *testing.B) {
	client := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache())
	cfg := client.testSocketConfig(false)
	server := base.HostPortPair{Host: "proxy.example", Port: 443}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		s := newSSLClientSocket(client, nil, server, cfg)
		if _, err := s.init(ctx, clientSSLContext); err != nil {
			b.Fatal(err)
		}
	}
}

type testSSLConfigService struct {
	config   ContextConfig
	lastHost string
}

func (s *testSSLConfigService) GetSSLContextConfig() ContextConfig { return s.config.clone() }

func (s *testSSLConfigService) GetEchMode(hostname string) base.EchMode {
	s.lastHost = hostname
	return base.EchDisabled
}

func TestTCPAndQUICConfigService(t *testing.T) {
	svc := &testSSLConfigService{config: newSSLContextConfig()}
	svc.config.trustAnchorIDs = []byte{1, 5}
	ctx := NewClientContext(svc, nil, NewClientSessionCache())
	svc.config.trustAnchorIDs = []byte{1, 6}
	tcp := ctx.tlsConfig(nil, "tcp.example", 443, false)
	if svc.lastHost != "tcp.example" || tcp.EnableECHGrease || !bytes.Equal(tcp.RequestedTrustAnchors, []byte{1, 5}) {
		t.Fatalf("TCP host %q ECH GREASE %v IDs %x", svc.lastHost, tcp.EnableECHGrease, tcp.RequestedTrustAnchors)
	}
	quic := GetQUICSSLConfig(ctx.sslConfigService, ctx.getEchMode("quic.example"), nil)
	if svc.lastHost != "quic.example" || quic.ECHGreaseEnabled || !bytes.Equal(quic.TrustAnchorIDs, []byte{1, 6}) {
		t.Fatalf("QUIC host %q config %+v", svc.lastHost, quic)
	}
	quic.TrustAnchorIDs[0] ^= 1
	tcp.RequestedTrustAnchors[0] ^= 1
	if svc.config.trustAnchorIDs[0] != 1 || ctx.SelectAllTrustAnchorIDs()[0] != 1 {
		t.Fatal("connection changed the service or context snapshot")
	}
}

func TestNaiveConfigServiceReturnsCopy(t *testing.T) {
	svc := NewNaiveConfigService()
	cfg := svc.GetSSLContextConfig()
	cfg.supportedNamedGroups[0].groupID = 0
	cfg.trustAnchorIDs[0] ^= 1
	other := svc.GetSSLContextConfig()
	if other.supportedNamedGroups[0].groupID == 0 || bytes.Equal(other.trustAnchorIDs, cfg.trustAnchorIDs) {
		t.Fatal("connection mutated the service config")
	}
}

func TestProxyEarlyDataOverridesContext(t *testing.T) {
	client := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache())
	socket := newSSLClientSocket(client, nil, base.HostPortPair{Host: "proxy.test", Port: 443}, client.testSocketConfig(false))
	defaults := newSSLContext(false)
	defaults.EnableEarlyData = true
	if _, err := socket.init(context.Background(), defaults); err != nil {
		t.Fatal(err)
	}
	if socket.ssl.EnableEarlyData || socket.ssl.GetMode()&bssl.SSL_MODE_ENABLE_FALSE_START == 0 || !defaults.EnableEarlyData {
		t.Fatal("proxy SSLConfig must disable TCP early data per socket and preserve False Start")
	}
}

func TestDisabledSessionCache(t *testing.T) {
	ctx := NewClientContext(NewNaiveConfigService(), nil, nil)
	s := newSSLClientSocket(ctx, nil, base.HostPortPair{Host: "proxy.test", Port: 443}, ctx.testSocketConfig(false))
	cfg, err := s.init(context.Background(), clientSSLContext)
	if err != nil || !cfg.EnableECHGrease || len(cfg.RequestedTrustAnchors) == 0 {
		t.Fatalf("Init without session cache: %v", err)
	}
	s.newSessionCallback(new(bssl.Session))
}
