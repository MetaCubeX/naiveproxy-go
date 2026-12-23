package quic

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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

type peer struct {
	ctx          context.Context
	port, target int
	client       *core.CryptoClientConfig
	commands     io.Writer
}

func startPeer(t *testing.T, mode string) *peer {
	t.Helper()
	python := os.Getenv("H3_TEST_PYTHON")
	if python == "" {
		t.Skip("set H3_TEST_PYTHON to a Python installation with aioquic and cryptography")
	}
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, python, "-B", "../../../tools/interop/http3_peer.py", dir, mode)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	})
	p := &peer{ctx: ctx, commands: stdin}
	if _, err = fmt.Fscan(bufio.NewReader(stdout), &p.port, &p.target); err != nil {
		t.Fatal(err)
	}
	pem, err := os.ReadFile(filepath.Join(dir, "root.pem"))
	if err != nil {
		t.Fatal(err)
	}
	v, err := cert.NewVerifier(pem)
	if err != nil {
		t.Fatal(err)
	}
	pool := testSessionPool(t)
	pool.certVerifier = v
	key := testSessionAliasKey(uint16(p.port))
	pool.params.OriginsToForceQUICOn.Insert(key.Destination)
	handle := pool.createCryptoConfigHandle(newQuicCryptoClientConfigKey(key.SessionKey))
	p.client = handle.getConfig()
	handle.release()
	return p
}

func (p *peer) dial(t *testing.T) *Session {
	t.Helper()
	return p.dialWith(t, nil)
}
func (p *peer) dialWith(t *testing.T, wrap func(net.Conn) net.Conn) *Session {
	t.Helper()
	ctx, cancel := context.WithTimeout(p.ctx, 6*time.Second)
	defer cancel()
	proxy := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(p.port))
	pool := testSessionPool(t)
	pool.clientSocketFactory = socket.Network{
		Resolve: func(context.Context) (socket.ServiceEndpoint, error) {
			return socket.ServiceEndpoint{AddrPort: proxy}, nil
		},
		Dial: func(ctx context.Context, network string, endpoint netip.AddrPort) (net.Conn, error) {
			if network != "udp" || endpoint != proxy {
				return nil, fmt.Errorf("unexpected QUIC dial %q %v", network, endpoint)
			}
			return p.openSocket(ctx, wrap)
		},
	}
	key := testSessionAliasKey(uint16(p.port))
	handle := pool.createCryptoConfigHandle(newQuicCryptoClientConfigKey(key.SessionKey))
	handle.owner.config = p.client
	handle.release()
	s, err := acquire(ctx, pool, key, nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = s.Close() })
	return s
}

// Tests that drive handshake completion themselves still create and
// register the session through the pool, with the peer's ticket cache.
func (p *peer) createSession(t *testing.T, pool *SessionPool, udp net.Conn, requireConfirmation bool) *Session {
	t.Helper()
	key := testSessionAliasKey(uint16(p.port))
	var session *Session
	var err error
	pool.Runner.Call(func() {
		handle := pool.createCryptoConfigHandle(newQuicCryptoClientConfigKey(key.SessionKey))
		handle.owner.config = p.client
		handle.release()
		session, err = pool.createSessionHelper(key, cert.VerifyDisableNetworkFetches, requireConfirmation, socket.ServiceEndpoint{}, udp)
	})
	if err != nil {
		t.Fatal(err)
	}
	return session
}

func (p *peer) openSocket(ctx context.Context, wrap func(net.Conn) net.Conn) (net.Conn, error) {
	udp, err := new(net.Dialer).DialContext(ctx, "udp", "127.0.0.1:"+strconv.Itoa(p.port))
	if err != nil {
		return nil, err
	}
	if wrap != nil {
		udp = wrap(udp)
	}
	return udp, nil
}

func (p *peer) request(op string) testutil.Request {
	return testutil.Request{Priority: base.DefaultPriority, Headers: common.Headers{
		{Name: ":method", Value: "CONNECT"}, {Name: ":authority", Value: "127.0.0.1:" + strconv.Itoa(p.target)},
		{Name: "proxy-authorization", Value: "Basic ZGVtbzpwYXNz"}, {Name: "x-test", Value: op},
	}}
}
func (p *peer) connect(s *Session, index int) (testutil.Stream, error) {
	ctx, cancel := context.WithTimeout(p.ctx, 6*time.Second)
	defer cancel()
	req := p.request("connect")
	req.Priority = base.RequestPriority(index % 6)
	queued := false
	req.OnQueued = func() {
		if queued {
			panic("duplicate OnQueued")
		}
		queued = true
	}
	r, err := testutil.RoundTrip(ctx, s, req)
	if err != nil {
		return nil, err
	}
	if !queued || r.StatusCode != 200 || headerblock.Get(r.Headers, "padding-type-reply") != "0" || headerblock.Get(r.Headers, "x-proxy") != "Independent QUIC loopback peer" {
		return nil, fmt.Errorf("stream %d invalid response %+v", r.Body.(*testStream).ID(), r)
	}
	return r.Body, nil
}

func echo(st testutil.Stream, data []byte) error {
	defer st.Close()
	return echoWithoutDisconnect(st, data)
}

func echoWithoutDisconnect(st testutil.Stream, data []byte) error {

	sent := make(chan error, 1)
	go func() {
		n, err := st.Write(data)
		if err == nil && n != len(data) {
			err = io.ErrShortWrite
		}
		if err == nil {
			err = st.CloseWrite()
		}
		sent <- err
	}()
	echoed, err := io.ReadAll(st)
	if err != nil {
		return fmt.Errorf("read %d/%d on stream %d: %w", len(echoed), len(data), st.(*testStream).ID(), err)
	}
	if e := <-sent; e != nil {
		return e
	}
	if !bytes.Equal(echoed, data) {
		return fmt.Errorf("stream %d echo got %d bytes, want %d", st.(*testStream).ID(), len(echoed), len(data))
	}
	return nil
}

func TestHTTP3Connect(t *testing.T) {
	for _, mode := range []string{"accept", "reject", "retry"} {
		t.Run(mode, func(t *testing.T) {
			p := startPeer(t, mode)
			s := p.dial(t)
			resp, err := testutil.RoundTrip(p.ctx, s, testutil.Request{Priority: base.Highest, EndStream: true, Headers: common.Headers{
				{Name: ":method", Value: "GET"}, {Name: ":authority", Value: "proxy.example"},
				{Name: ":scheme", Value: "https"}, {Name: ":path", Value: "/"},
			}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = io.ReadAll(resp.Body); err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			const count = 8
			results := make(chan error, count)
			for i := 0; i < count; i++ {
				go func(index int) {
					st, e := p.connect(s, index)
					if e == nil {
						e = echo(st, bytes.Repeat([]byte{0xa5, byte(index)}, 125000+index))
					}
					results <- e
				}(i)
			}
			for i := 0; i < count; i++ {
				if err = <-results; err != nil {
					t.Error(err)
				}
			}
			if t.Failed() {
				t.Fatalf("connection error: %v", s.Err())
			}
			var encoding, decoding bool
			var maximum uint64
			var fieldSectionSize uint
			var active int
			s.call(func() {
				encoding, decoding = s.Encoder.DynamicTableEntryReferenced(), s.Decoder.DynamicTableEntryReferenced()
				maximum = s.Encoder.MaximumDynamicTableCapacity()
				fieldSectionSize = s.MaxOutboundHeaderListSize
				active = s.activeStreamCount()
			})
			if maximum > 0 && !encoding {
				t.Error("peer negotiated QPACK but outgoing headers did not refer to entries")
			}
			if !decoding {
				t.Error("no incoming QPACK references")
			}
			if active != 0 {
				t.Errorf("streams leaked: %d", active)
			}
			_ = s.Close()
			next := p.dial(t)
			next.call(func() {
				if !next.GetCryptoStream().ResumptionAttempted() || next.Encoder.MaximumDynamicTableCapacity() != maximum ||
					next.MaxOutboundHeaderListSize != fieldSectionSize {
					t.Errorf("session ticket did not restore QPACK capacity %d and field section limit %d", maximum, fieldSectionSize)
				}
			})
			st, err := p.connect(next, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err = echo(st, bytes.Repeat([]byte("resumed"), 18000)); err != nil {
				t.Fatal(err)
			}
			var accepted bool
			next.call(func() { accepted = next.GetCryptoStream().EarlyDataAccepted() })
			if accepted != (mode != "reject") {
				t.Fatalf("unexpected 0-RTT result: %v", accepted)
			}
		})
	}
}

func checkProxyState(t *testing.T, st testutil.Stream, wantConnected, wantIdle bool) {
	t.Helper()
	checkStreamState(t, st.(*testStream), wantConnected, wantIdle)
}

func checkStreamState(t *testing.T, stream *testStream, wantConnected, wantIdle bool) {
	t.Helper()
	var connected, idle bool
	stream.session.call(func() {
		connected = stream.streamHandle.IsOpen()
		idle = connected && !stream.streamHandle.HasBytesToRead()
	})
	if connected != wantConnected || idle != wantIdle {
		t.Fatalf("stream %d: connected=%t idle=%t, want %t %t", stream.ID(), connected, idle, wantConnected, wantIdle)
	}
}

func TestHTTP3ContinuousPreambleRead(t *testing.T) {
	p := startPeer(t, "accept")
	for _, tc := range []struct {
		name, path string
		blocks     int
		cancel     func(*testStream) error
		wantErr    error
	}{
		{"close-stream", "/continuous.css", 12, (*testStream).Close, net.ErrClosed},
		{"close-session", "/continuous.js", 20, func(st *testStream) error { return st.session.Close() }, net.ErrClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := p.dial(t)
			resp, err := testutil.RoundTrip(p.ctx, s, testutil.Request{Priority: base.Highest, EndStream: true, Headers: common.Headers{
				{Name: ":method", Value: "GET"}, {Name: ":authority", Value: "proxy.example"},
				{Name: ":scheme", Value: "https"}, {Name: ":path", Value: tc.path},
			}})
			if err != nil {
				t.Fatal(err)
			}
			st := resp.Body.(*testStream)
			defer st.Close()

			// The sequencer must continue decoding through trailers even when
			// no application Read has consumed the first DATA frame yet.
			waitForStream(t, st, func(*core.SpdyStream) bool {
				if !st.TrailersDecompressed() {
					return false
				}
				it := st.ReceivedTrailers.Find("x-continuous")
				return it != nil && it.Value() == "done"
			})
			checkProxyState(t, st, true, false)
			var body []byte
			for i := 0; i < tc.blocks; i++ {
				body = append(body, bytes.Repeat([]byte{byte(i)}, 4096)...)
			}
			body = append(body, '!')
			// PreambleGetter reads a non-root response only once, into 64 KiB.
			buf := make([]byte, 64<<10)
			want := len(body)
			if want > len(buf) {
				want = len(buf)
			}
			n, err := st.Read(buf)
			if err != nil || n != want || !bytes.Equal(buf[:n], body[:want]) {
				t.Fatalf("first read %d, want %d: %v", n, want, err)
			}
			checkProxyState(t, st, true, want == len(body))
			tail := make([]byte, len(body)-want)
			if n, err = io.ReadFull(st, tail); err != nil || !bytes.Equal(tail, body[want:]) {
				t.Fatalf("tail %d: %v", n, err)
			}
			checkProxyState(t, st, true, true)

			// QuicProxyClientSocket never requests trailing headers. Even
			// after the sequencer drains, ReadBody cannot signal EOF yet.
			waitForStream(t, st, func(*core.SpdyStream) bool { return st.IsSequencerClosed() })
			result := make(chan error, 1)
			go func() {
				_, err := st.Read(buf)
				result <- err
			}()
			waitForStream(t, st, func(*core.SpdyStream) bool { return st.readBodyCallback != nil })
			if err = tc.cancel(st); err != nil {
				t.Fatal(err)
			}
			select {
			case err = <-result:
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("pending read returned %v, want %v", err, tc.wantErr)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("pending read still blocked after cancellation")
			}
		})
	}
}

func TestHTTP3ResumeBlockedRegion(t *testing.T) {
	p := startPeer(t, "accept")
	s := p.dial(t)
	stream, err := testutil.OpenRequest(p.ctx, s, p.request("blocked-resume"))
	if err != nil {
		t.Fatal(err)
	}
	st := stream.(*testStream)
	defer st.Close()
	ctx, cancel := context.WithTimeout(p.ctx, 6*time.Second)
	defer cancel()

	// A blocked QPACK section and the beginning of DATA share one
	// sequencer block. The peer sends the insert only after our signal.
	waitForStream(t, st, func(q *core.SpdyStream) bool {
		return q.BlockedOnDecodingHeaders() && st.FinReceived()
	})
	if err := st.startHeaders(); err != base.ERR_IO_PENDING {
		t.Fatalf("premature response: %v", err)
	}
	if _, err = st.Write([]byte("unblock")); err != nil {
		t.Fatal(err)
	}
	resp, err := testutil.ReadResponse(ctx, st)
	if err != nil || resp.StatusCode != 200 || headerblock.Get(resp.Headers, "x-unblocked") != "yes" {
		t.Fatalf("resumed response %+v: %v", resp, err)
	}
	if err = st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(st)
	if err != nil || !bytes.Equal(got, bytes.Repeat([]byte("resumed"), 5000)) {
		t.Fatalf("resumed body length %d: %v", len(got), err)
	}
	// The decoder acknowledgement also has to be accepted by the peer.
	good, err := p.connect(s, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err = echo(good, []byte("next request")); err != nil {
		t.Fatal(err)
	}
}

func TestHTTP3ResetUnreadData(t *testing.T) {
	p := startPeer(t, "accept")
	s := p.dial(t)
	resp, err := testutil.RoundTrip(p.ctx, s, p.request("reset-unread-data"))
	if err != nil {
		t.Fatal(err)
	}
	st := resp.Body.(*testStream)
	defer st.Close()

	waitForStream(t, st, (*core.SpdyStream).HasBytesToRead)
	var buf [17]byte
	if _, err = io.ReadFull(st, buf[:]); err != nil || !bytes.Equal(buf[:], bytes.Repeat([]byte{'x'}, len(buf))) {
		t.Fatalf("first body bytes: %x %v", buf, err)
	}
	// A fresh ReadBody after the reset must see the closed read side
	// even if the HTTP/3 decoder previously held unread DATA.
	if _, err = st.Write([]byte("discard the unread response")); err != nil {
		t.Fatal(err)
	}
	waitForReadReset(t, st)
	if n, err := st.Read(buf[:]); n != 0 || err != io.EOF {
		t.Fatalf("stale DATA after reset: %d %v", n, err)
	}
	checkProxyState(t, st, true, true)
	if _, err = st.Write([]byte("peer reset affects only reads")); err != nil {
		t.Fatal(err)
	}
}

func TestHTTP3PreambleSocketState(t *testing.T) {
	p := startPeer(t, "accept")
	s := p.dial(t)
	resp, err := testutil.RoundTrip(p.ctx, s, testutil.Request{Priority: base.Highest, EndStream: true, Headers: common.Headers{
		{Name: ":method", Value: "GET"}, {Name: ":authority", Value: "proxy.example"},
		{Name: ":scheme", Value: "https"}, {Name: ":path", Value: "/"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatal(err)
	}
	// Reading EOF does not call Handle::OnFinRead. The preamble handle
	// survives GOAWAY above its ID but not the transport closing.
	checkProxyState(t, resp.Body, true, true)
	if _, err = testutil.RoundTrip(p.ctx, s, p.request("goaway")); !errors.Is(err, base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED) {
		t.Fatal(err)
	}
	checkProxyState(t, resp.Body, true, true)
	_ = s.Close()
	checkProxyState(t, resp.Body, false, false)
}

func TestHTTP3DisconnectAfterFin(t *testing.T) {
	p := startPeer(t, "trace-eof")
	s := p.dial(t)
	get := testutil.Request{Priority: base.Highest, EndStream: true, Headers: common.Headers{
		{Name: ":method", Value: "GET"}, {Name: ":authority", Value: "proxy.example"},
		{Name: ":scheme", Value: "https"}, {Name: ":path", Value: "/"},
	}}
	first, err := testutil.RoundTrip(p.ctx, s, get)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(first.Body); err != nil {
		t.Fatal(err)
	}
	checkProxyState(t, first.Body, true, true)
	_ = first.Body.Close()
	_ = first.Body.Close()
	checkProxyState(t, first.Body, false, false)
	second, err := p.connect(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := echoWithoutDisconnect(second, []byte("read through remote FIN")); err != nil {
		t.Fatal(err)
	}
	checkProxyState(t, second, true, true)
	_ = second.Close()
	_ = second.Close()
	checkProxyState(t, second, false, false)
	// Flush both disconnects before closing the connection. Leave this
	// final handle alive for the session-level close without another reset.
	last, err := testutil.RoundTrip(p.ctx, s, get)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(last.Body); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	checkProxyState(t, last.Body, false, false)
}

func TestHTTP3CancelAndGoAway(t *testing.T) {
	p := startPeer(t, "trace-cancel")
	s := p.dial(t)
	st, err := testutil.OpenRequest(p.ctx, s, p.request("hang"))
	if err != nil {
		t.Fatal(err)
	}
	handle := st.(*testStream)
	if !handle.IsOpen() {
		t.Fatal("request detached before receiving a response")
	}
	if err := handle.startHeaders(); err != base.ERR_IO_PENDING {
		t.Fatal("premature response")
	}
	ctx, cancel := context.WithTimeout(p.ctx, 40*time.Millisecond)
	defer cancel()
	if _, err = st.ReadResponse(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("header deadline: %v", err)
	}
	_ = st.Close()
	if handle.IsOpen() {
		t.Fatal("canceled request still has an open handle")
	}
	handle.SetPriority(base.Highest)
	if _, err = st.ReadResponse(p.ctx); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read after cancel: %v", err)
	}
	st, err = testutil.OpenRequest(p.ctx, s, p.request("reset"))
	if err != nil {
		t.Fatal(err)
	}
	// An IETF RESET_STREAM closes only the read side. Even without
	// response headers the client waits for the other half or cancellation.
	waitForReadReset(t, st)
	checkProxyState(t, st, true, true)
	headerCtx, stop := context.WithTimeout(p.ctx, 40*time.Millisecond)
	defer stop()
	if _, err = st.ReadResponse(headerCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("read-only reset before headers: %v", err)
	}
	if _, err = testutil.RoundTrip(p.ctx, s, p.request("invalid-headers")); !errors.Is(err, base.ERR_QUIC_PROTOCOL_ERROR) {
		t.Fatalf("invalid response headers: %v", err)
	}
	if !s.CanOpenStream() {
		t.Fatalf("stream error closed the session: %v", s.Err())
	}
	st, err = p.connect(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = testutil.RoundTrip(p.ctx, s, p.request("goaway")); !errors.Is(err, base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED) {
		t.Fatal(err)
	}
	if s.CanOpenStream() {
		t.Fatal("session still open for new streams")
	}
	s.call(func() {
		if !st.(*testStream).sessionHandle.IsConnected() {
			t.Error("GOAWAY detached the session handle")
		}
	})
	if _, err = testutil.OpenRequest(p.ctx, s, p.request("connect")); !errors.Is(err, base.ERR_CONNECTION_CLOSED) {
		t.Fatal(err)
	}
	checkProxyState(t, st, true, true)
	if err = echoWithoutDisconnect(st, []byte("earlier stream survives GOAWAY")); err != nil {
		t.Fatal(err)
	}
}

func TestHTTP3PostedHeadersAndGoAway(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		err    error
		closed bool
	}{
		{"reject", 0, base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED, false},
		{"accept", 200, nil, false},
		{"hints", 103, nil, false},
		{"reject-close", 0, base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED, true},
		{"accept-close", 0, base.ERR_QUIC_PROTOCOL_ERROR, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := startPeer(t, "trace-posted")
			s := p.dial(t)
			ctx, cancel := context.WithTimeout(p.ctx, 5*time.Second)
			defer cancel()
			raw, err := testutil.OpenRequest(ctx, s, p.request("reply-before-goaway"))
			if err != nil {
				t.Fatal(err)
			}
			st := raw.(*testStream)
			defer st.Close()
			if err := st.startHeaders(); err != base.ERR_IO_PENDING {
				t.Fatal("expected a pending header read")
			}
			if _, err = st.Write([]byte(tc.name)); err != nil {
				t.Fatal(err)
			}
			response, err := testutil.ReadResponse(ctx, st)
			if !errors.Is(err, tc.err) || tc.status != 0 && (response == nil || response.StatusCode != tc.status) {
				t.Fatalf("response %+v, error %v", response, err)
			}
			if tc.closed {
				select {
				case <-s.Done():
					s.call(func() {
						if st.readHeadersCallback != nil || s.sessionPool != nil {
							t.Error("close did not drain posted header and pool callbacks")
						}
					})
				case <-ctx.Done():
					t.Fatal("connection remained open after duplicate SETTINGS")
				}
			}
			// Early Hints runs synchronously. GOAWAY must cancel the posted
			// final-header callback only for a stream at or above its bound.
			for s.CanOpenStream() && ctx.Err() == nil {
				time.Sleep(time.Millisecond)
			}
			s.call(func() {
				if !s.GoAwayReceived() || !st.initialHeadersArrived || st.headersDelivered != (tc.status == 200) {
					t.Errorf("GOAWAY %v, initial headers arrived %v, delivered %v", s.GoAwayReceived(), st.initialHeadersArrived, st.headersDelivered)
				}
			})
		})
	}
}

func TestHTTP3GoAwayBeforeReleaseStream(t *testing.T) {
	p := startPeer(t, "accept")
	s := p.dial(t)
	s.call(func() {
		first, last := s.createHandle(), s.createHandle()
		for _, h := range []*SessionHandle{first, last} {
			if err := h.RequestStream(p.ctx, func(error) {
				t.Error("synchronous stream request invoked its callback")
			}); err != nil {
				t.Errorf("request stream: %v", err)
				return
			}
		}
		// GOAWAY can reach a stream while its session handle still owns it.
		// Both streams already have their decoders and handles attached.
		s.OnHttp3GoAway(uint64(last.streamRequest.stream.ID()))
		accepted, rejected := first.ReleaseStream(), last.ReleaseStream()
		if !accepted.IsOpen() || accepted.HasBytesToRead() || rejected.IsOpen() {
			t.Error("GOAWAY did not detach the rejected stream")
		}
		writeErr := rejected.WriteStreamData([]byte("data"), false, nil)
		if !errors.Is(rejected.err, base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED) ||
			!errors.Is(writeErr, base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED) {
			t.Errorf("GOAWAY handle error %v, write error %v", rejected.err, writeErr)
		}
	})
	if _, err := s.RequestStream(p.ctx, nil); !errors.Is(err, base.ERR_CONNECTION_CLOSED) {
		t.Fatalf("new stream after GOAWAY: %v", err)
	}
}

func TestHTTP3StaticStreamBinding(t *testing.T) {
	p := startPeer(t, "exact-static-limit")
	s := p.dial(t)
	s.call(func() {
		control, decoder, encoder := s.SendControlStream, s.QpackDecoderSendStream, s.QpackEncoderSendStream
		s.MaybeInitializeHttp3UnidirectionalStreams()
		if s.SendControlStream != control || s.QpackDecoderSendStream != decoder || s.QpackEncoderSendStream != encoder {
			t.Error("recreated a static stream")
		}
	})

	for i := 0; i < 2; i++ {
		st, err := p.connect(s, i)
		if err != nil {
			t.Fatal(err)
		}
		if err = echo(st, []byte("survives duplicate binding attempt")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestHTTP3StaticStreamLimits(t *testing.T) {
	for _, tc := range []struct {
		mode, reason string
		code         uint64
	}{
		{"short-static-limit", "new unidirectional limit 2 decreases the current limit: 3", 0xa},
		{"reject-static-limit", "Server rejected 0-RTT, aborting because new unidirectional initial stream limit 2 is less than current open streams: 3", 0x1},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			p := startPeer(t, tc.mode)
			if tc.mode == "reject-static-limit" {
				s := p.dial(t)
				st, err := p.connect(s, 0)
				if err != nil {
					t.Fatal(err)
				}
				if err = echo(st, []byte("obtain session ticket")); err != nil {
					t.Fatal(err)
				}
				_ = s.Close()
			}
			ctx, cancel := context.WithTimeout(p.ctx, 4*time.Second)
			defer cancel()
			udp, err := p.openSocket(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			// Require confirmation even when the cached ticket can send
			// SETTINGS early. The peer's new limits must fail the handshake.
			pool := testSessionPool(t)
			app := p.createSession(t, pool, udp, true)
			app.StartReading()
			err = app.cryptoConnectAndWait(ctx)
			if err == nil {
				t.Fatal("accepted a peer with only two unidirectional streams")
			}
			var ce *core.ConnectionError
			if !errors.As(err, &ce) || ce.Application || ce.Remote || ce.Code != tc.code || ce.Reason != tc.reason {
				t.Fatalf("transport error: %v", err)
			}
		})
	}
}

func TestHTTP3HandleCloseWithAndWithoutFin(t *testing.T) {
	p := startPeer(t, "accept")
	for _, tc := range []struct {
		name string
		code core.QuicErrorCode
		want error
	}{
		{"no-error", core.NoError, base.ERR_CONNECTION_CLOSED},
		{"protocol-error", core.HTTPClosedCriticalStream, base.ERR_QUIC_PROTOCOL_ERROR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := p.dial(t)
			// A completed GET still has an attached handle. Keep a second
			// request open without either FIN on the very same connection.
			response, err := testutil.RoundTrip(p.ctx, s, testutil.Request{
				Priority: base.Highest, EndStream: true, Headers: common.Headers{
					{Name: ":method", Value: "GET"}, {Name: ":authority", Value: "proxy.example"},
					{Name: ":scheme", Value: "https"}, {Name: ":path", Value: "/"},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			completed := response.Body.(*testStream)
			waitForStream(t, completed, func(stream *core.SpdyStream) bool {
				return stream.StreamError() == core.StreamNoError && stream.ConnectionError() == core.NoError &&
					stream.FinSent() && stream.FinReceived()
			})
			pending, err := testutil.OpenRequest(p.ctx, s, p.request("hang"))
			if err != nil {
				t.Fatal(err)
			}
			if err := pending.(*testStream).startHeaders(); err != base.ERR_IO_PENDING {
				t.Fatal("unexpected CONNECT response")
			}
			s.call(func() { s.RequestClose(uint32(tc.code), "end of test") })
			<-s.Done()
			s.call(func() {
				if s.sessionPool != nil {
					t.Error("session still registered after close notification")
				}
			})
			if pending.(*testStream).sessionHandle.IsConnected() {
				t.Fatal("session handle still attached after connection close")
			}
			if completed.IsOpen() || pending.(*testStream).IsOpen() {
				t.Fatal("session closure did not detach both handles")
			}
			if _, rv := completed.handleIOComplete(0, nil); (tc.code == core.NoError && rv != nil) || (tc.code != core.NoError && !errors.Is(rv, tc.want)) {
				t.Fatalf("completion after FIN: %v", rv)
			}
			if _, rv := pending.(*testStream).handleIOComplete(0, nil); !errors.Is(rv, base.ERR_QUIC_PROTOCOL_ERROR) {
				t.Fatalf("completion before FIN: %v", rv)
			}
			if _, rv := completed.handleIOComplete(0, io.ErrShortWrite); rv != io.ErrShortWrite {
				t.Fatalf("lost synchronous write error: %v", rv)
			}
			if !errors.Is(completed.err, tc.want) {
				t.Fatalf("stream with both FINs: %v, want %v", completed.err, tc.want)
			}
			if _, err = pending.ReadResponse(p.ctx); !errors.Is(err, base.ERR_QUIC_PROTOCOL_ERROR) {
				t.Fatalf("stream lacking FINs: %v", err)
			}
			if s.activeStreamCount() != 0 {
				t.Fatalf("active handles after shutdown: %d", s.activeStreamCount())
			}
		})
	}
}

func (p *peer) expectConnectionError(t *testing.T, s *Session, op string, code core.QuicErrorCode, wire uint64) *core.ConnectionError {
	t.Helper()
	ctx, cancel := context.WithTimeout(p.ctx, 4*time.Second)
	defer cancel()
	_, err := testutil.RoundTrip(ctx, s, p.request(op))
	if !errors.Is(err, base.ERR_QUIC_PROTOCOL_ERROR) {
		t.Fatalf("response: %v", err)
	}
	select {
	case <-s.Done():
	case <-ctx.Done():
		t.Fatal("connection not closed")
	}
	var ce *core.ConnectionError
	if !errors.As(s.SpdySession.Err(), &ce) || ce.Remote || ce.Code != wire {
		t.Fatalf("transport error: %v", s.SpdySession.Err())
	}
	if ce.InternalCode() != uint32(code) {
		t.Fatalf("protocol error: got %d, want %d", ce.InternalCode(), code)
	}
	return ce
}

func TestHTTP3DatagramConnectionError(t *testing.T) {
	p := startPeer(t, "datagram")
	s := p.dial(t)
	st, err := p.connect(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := echoWithoutDisconnect(st, []byte("CONNECT before DATAGRAM")); err != nil {
		t.Fatal(err)
	}
	ce := p.expectConnectionError(t, s, "invalid-quarter-id", core.HTTPFrameError, 0x106)
	if !ce.Application || ce.Reason != "Received HTTP Datagram with invalid quarter stream ID 1073741824" {
		t.Fatalf("unexpected DATAGRAM close %v", ce)
	}
}

func TestHTTP3ConnectionErrors(t *testing.T) {
	p := startPeer(t, "accept")
	for _, tc := range []struct {
		op   string
		code core.QuicErrorCode
		wire uint64
	}{
		{"duplicate-settings", core.HTTPInvalidFrameSequenceOnControlStream, 0x105},
		{"stop-control", core.HTTPClosedCriticalStream, 0x104},
		{"fin-control", core.InvalidStreamID, 0xa},
		{"second-control", core.HTTPDuplicateUnidirectionalStream, 0x103},
		{"reset-encoder", core.HTTPClosedCriticalStream, 0x104},
		{"invalid-priority", core.InvalidPriorityUpdate, 0x101},
		{"bad-data", core.HTTPInvalidFrameSequenceOnSpdyStream, 0x105},
	} {
		t.Run(tc.op, func(t *testing.T) {
			p.expectConnectionError(t, p.dial(t), tc.op, tc.code, tc.wire)
		})
	}
}

func waitForStream(t *testing.T, stream testutil.Stream, condition func(*core.SpdyStream) bool) {
	t.Helper()
	st := stream.(*testStream)
	s := st.session
	deadline := time.Now().Add(3 * time.Second)
	for {
		var ready bool
		var err error
		s.call(func() { ready, err = condition(st.SpdyStream), st.err })
		if ready {
			return
		}
		if err != nil || time.Now().After(deadline) {
			t.Fatalf("stream state did not arrive: %v / %v", err, s.Err())
		}
		time.Sleep(time.Millisecond)
	}
}

func waitForReadReset(t *testing.T, stream testutil.Stream) {
	t.Helper()
	st := stream.(*testStream)
	waitForStream(t, st, func(*core.SpdyStream) bool {
		return st.ReadSideClosed() && !st.SpdyStream.HasBytesToRead()
	})
}

func TestHTTP3Resets(t *testing.T) {
	p := startPeer(t, "trace-resets")
	s := p.dial(t)
	st, err := testutil.OpenRequest(p.ctx, s, p.request("blocked-reset"))
	if err != nil {
		t.Fatal(err)
	}
	waitForStream(t, st, (*core.SpdyStream).BlockedOnDecodingHeaders)
	handle := st.(*testStream)
	if err := handle.startHeaders(); err != base.ERR_IO_PENDING {
		t.Fatal("blocked headers completed early")
	}
	if _, err = st.Write([]byte("reset now")); err != nil {
		t.Fatal(err)
	}
	waitForReadReset(t, st)
	if len(handle.headers) != 0 {
		t.Fatal("RESET_STREAM alone completed blocked headers")
	}
	// Handle::ReadBody observes read_side_closed() while ReadInitialHeaders
	// is still pending.
	if _, err := st.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("new Fast Open read after reset: %v", err)
	}
	if _, err = st.Write([]byte("stop now")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(p.ctx, 2*time.Second)
	defer cancel()
	if _, err = st.ReadResponse(ctx); !errors.Is(err, base.ERR_QUIC_PROTOCOL_ERROR) {
		t.Fatalf("reset on blocked headers: %v", err)
	}
	resp, err := testutil.RoundTrip(p.ctx, s, p.request("reset-after-response"))
	if err != nil {
		t.Fatal(err)
	}
	stream := resp.Body

	if _, err = stream.Write([]byte("reset response")); err != nil {
		t.Fatal(err)
	}
	waitForReadReset(t, stream)
	if _, err = stream.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("reset response: %v", err)
	}
	checkProxyState(t, stream, true, true)
	if _, err = stream.Write([]byte("request remains writable")); err != nil {
		t.Fatal(err)
	}
	if err = stream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	checkProxyState(t, stream, false, false)
	_ = stream.Close()
	if _, err = stream.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	resp, err = testutil.RoundTrip(p.ctx, s, p.request("reset-pending"))
	if err != nil {
		t.Fatal(err)
	}
	pending := resp.Body.(*testStream)
	defer pending.Close()
	result := make(chan error, 1)
	go func() {
		_, err := pending.Read(make([]byte, 1))
		result <- err
	}()
	waitForStream(t, pending, func(*core.SpdyStream) bool { return pending.readBodyCallback != nil })
	if _, err = pending.Write([]byte("reset now")); err != nil {
		t.Fatal(err)
	}
	waitForReadReset(t, pending)
	s.call(func() {
		if pending.readBodyCallback == nil {
			t.Error("RESET_STREAM alone completed a pending body read")
		}
	})
	if _, err = pending.Write([]byte("stop now")); err != nil {
		t.Fatal(err)
	}
	if err = <-result; !errors.Is(err, base.ERR_QUIC_PROTOCOL_ERROR) {
		t.Fatalf("STOP_SENDING did not release pending read: %v", err)
	}
	checkProxyState(t, pending, false, false)
	if _, err := pending.Write([]byte("late")); !errors.Is(err, base.ERR_QUIC_PROTOCOL_ERROR) {
		t.Fatalf("write to detached handle after STOP_SENDING: %v", err)
	}
	good, err := p.connect(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = echoWithoutDisconnect(good, []byte("new stream after isolated errors")); err != nil {
		t.Fatal(err)
	}
}

type writeGate struct {
	net.Conn
	paused  atomic.Bool
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (g *writeGate) resume() { g.once.Do(func() { close(g.release) }) }
func (g *writeGate) Write(data []byte) (int, error) {
	if g.paused.Load() {
		select {
		case g.entered <- struct{}{}:
		default:
		}
		select {
		case <-g.release:
		case <-time.After(5 * time.Second):
			return 0, os.ErrDeadlineExceeded
		}
	}
	return g.Conn.Write(data)
}
func (g *writeGate) Close() error { g.resume(); return g.Conn.Close() }

func TestHTTP3WriteBlockedAndResumed(t *testing.T) {
	p := startPeer(t, "accept")
	var gate *writeGate
	s := p.dialWith(t, func(c net.Conn) net.Conn {
		gate = &writeGate{Conn: c, release: make(chan struct{})}
		return gate
	})
	defer gate.resume()
	st, err := p.connect(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("0123456789abcdef"), 32768)
	gate.paused.Store(true)
	sent := make(chan error, 1)
	go func() {
		_, err := st.Write(payload)
		if err == nil {
			_, err = st.Write([]byte("next frame"))
		}
		if err == nil {
			err = st.CloseWrite()
		}
		sent <- err
	}()
	waitForStream(t, st, func(*core.SpdyStream) bool { return st.(*testStream).writeCallback != nil })
	gate.resume()
	got, err := io.ReadAll(st)
	if err != nil {
		t.Fatal(err)
	}
	if err = <-sent; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, append(payload, []byte("next frame")...)) {
		t.Fatalf("resumption corrupted DATA, got %d bytes", len(got))
	}
	_ = st.Close()
}

func TestHTTP3SlowReadDoesNotBlockSession(t *testing.T) {
	p := startPeer(t, "accept")
	s := p.dial(t)
	slow, err := p.connect(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("slow response"), 32000)

	if _, err = slow.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err = slow.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	waitForStream(t, slow, (*core.SpdyStream).HasBytesToRead)
	checkProxyState(t, slow, true, false)
	fast, err := p.connect(s, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err = echo(fast, []byte("independent response")); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(slow)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("slow stream got %d bytes: %v", len(got), err)
	}
	_ = slow.Close()
}

func TestHTTP3BlockedStreamRequests(t *testing.T) {
	for _, goaway := range []bool{false, true} {
		name := "grant"
		if goaway {
			name = "goaway"
		}
		t.Run(name, func(t *testing.T) {
			p := startPeer(t, "limited")
			s := p.dial(t)
			ctx, cancel := context.WithTimeout(p.ctx, 5*time.Second)
			defer cancel()
			type result struct {
				st  testutil.Stream
				err error
			}
			enqueue := func(wait context.Context) <-chan result {
				t.Helper()
				queued := make(chan struct{})
				out := make(chan result, 1)
				req := p.request("connect")
				req.OnQueued = func() { close(queued) }
				go func() { st, err := testutil.OpenRequest(wait, s, req); out <- result{st, err} }()
				select {
				case <-queued:
				case r := <-out:
					t.Fatalf("early return %+v", r)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
				return out
			}
			firstCtx, cancelFirst := context.WithCancel(ctx)
			defer cancelFirst()
			first := enqueue(firstCtx)
			skip, remove := context.WithCancel(ctx)
			middle := enqueue(skip)
			last := enqueue(ctx)
			remove()
			if r := <-middle; r.st != nil || !errors.Is(r.err, context.Canceled) {
				t.Fatalf("cancellation %+v", r)
			}
			n := s.pendingStreamRequests()
			if n != 2 || !s.CanOpenStream() {
				t.Fatalf("pending %d, error %v", n, s.Err())
			}
			command := "+"
			if goaway {
				command = "-"
			}
			if _, err := io.WriteString(p.commands, command); err != nil {
				t.Fatal(err)
			}
			if goaway {
				for s.CanOpenStream() {
					select {
					case <-ctx.Done():
						t.Fatal("no GOAWAY")
					case <-time.After(time.Millisecond):
					}
				}
				// No ID has been allocated, so neither request is rejected
				// by the GOAWAY stream-ID check.
				if n := s.pendingStreamRequests(); n != 2 {
					t.Fatalf("pending after GOAWAY: %d, error %v", n, s.Err())
				}
				if _, err := s.RequestStream(ctx, nil); !errors.Is(err, base.ERR_CONNECTION_CLOSED) {
					t.Fatalf("new stream after GOAWAY: %v", err)
				}
				cancelFirst()
				if r := <-first; r.st != nil || !errors.Is(r.err, context.Canceled) {
					t.Fatalf("cancel after GOAWAY %+v", r)
				}
				_ = s.Close()
				if r := <-last; r.st != nil || !errors.Is(r.err, base.ERR_CONNECTION_CLOSED) {
					t.Fatalf("connection close after GOAWAY %+v", r)
				}
			} else {
				for i, ch := range []<-chan result{first, last} {
					r := <-ch
					if r.err != nil || r.st.(*testStream).ID() != uint32(4*i) {
						t.Fatalf("request %d %+v", i, r)
					}
					response, err := testutil.ReadResponse(ctx, r.st)
					if err != nil || response.StatusCode != 200 {
						t.Fatalf("response %+v %v", response, err)
					}
					if err = echo(r.st, []byte("opened from queue")); err != nil {
						t.Fatal(err)
					}
				}
			}
			var pending, active int
			s.call(func() { pending, active = s.streamRequests.Len(), s.activeStreamCount() })
			if pending != 0 || active != 0 || s.CanOpenStream() == goaway {
				t.Fatalf("pending %d active %d error %v", pending, active, s.Err())
			}
		})
	}
}

// One MAX_STREAMS frame grants two IDs. OnRequestCompleteSuccess for
// the first must run before the next request is taken from the queue.
func TestStreamRequestFIFO(t *testing.T) {
	p := startPeer(t, "limited")
	s := p.dial(t)
	ctx, cancel := context.WithTimeout(p.ctx, 5*time.Second)
	defer cancel()
	type grant struct {
		index int
		id    uint32
	}
	grants := make(chan grant, 17)
	var pending []int
	s.call(func() {
		for i := 0; i < cap(grants); i++ {
			index, h := i, s.createHandle()
			if rv := h.RequestStream(ctx, func(rv error) {
				if rv != nil {
					t.Errorf("request %d: %v", index, rv)
					return
				}
				st := h.ReleaseStream()
				grants <- grant{index, st.ID()}
				st.Close()
				h.Close()
			}); rv != base.ERR_IO_PENDING {
				t.Errorf("request %d did not queue: %v", i, rv)
			}
			if i%3 == 1 {
				h.Close()
			} else {
				pending = append(pending, i)
			}
		}
		s.sessionPool.markAllActiveSessionsGoingAway()
	})
	if n := s.pendingStreamRequests(); n != len(pending) {
		t.Fatalf("pending requests after rotation = %d, want %d", n, len(pending))
	}
	if _, err := io.WriteString(p.commands, "F"); err != nil {
		t.Fatal(err)
	}
	for i, index := range pending {
		select {
		case got := <-grants:
			if want := (grant{index, uint32(i * 4)}); got != want {
				t.Fatalf("grant %d = %v, want %v", i, got, want)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if n := s.pendingStreamRequests(); n != 0 {
		t.Fatalf("retained %d stream requests", n)
	}
	cancel()
	called := 0
	if st, err := s.RequestStream(ctx, func() { called++ }); err != context.Canceled || st != nil || called != 0 {
		t.Fatalf("canceled before queue, stream %v, error %v, notifications %d", st, err, called)
	}
}

func TestHTTP3CancelNextRequestOnGrant(t *testing.T) {
	p := startPeer(t, "limited")
	s := p.dial(t)
	ctx, cancel := context.WithTimeout(p.ctx, 5*time.Second)
	defer cancel()
	var requests [3]*SessionHandle
	granted := make(chan uint32, len(requests))
	s.call(func() {
		for i := range requests {
			h := s.createHandle()
			requests[i] = h
			rv := h.RequestStream(ctx, func(rv error) {
				if rv != nil {
					t.Errorf("grant: %v", rv)
					return
				}
				if h == requests[0] {
					requests[1].Close()
				}
				if h == requests[1] {
					t.Error("canceled request received a stream")
				}
				granted <- h.ReleaseStream().ID()
			})
			if rv != base.ERR_IO_PENDING {
				t.Errorf("expected to queue stream request %d, got %v", i, rv)
			}
		}
	})
	if _, err := io.WriteString(p.commands, "+"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []uint32{0, 4} {
		select {
		case id := <-granted:
			if id != want {
				t.Fatalf("granted stream %d, want %d", id, want)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

// An immediately available stream runs DoRequestStreamComplete in DoLoop.
// A queued request completes through OnRequestCompleteSuccess or Failure
// without re-entering that state machine.
func TestHTTP3StreamRequestCompletion(t *testing.T) {
	for _, action := range []string{"grant", "close", "cancel"} {
		t.Run(action, func(t *testing.T) {
			p := startPeer(t, "limited")
			s := p.dial(t)
			var h *SessionHandle
			s.call(func() { h = s.createHandle() })
			defer s.call(h.Close)
			ctx, cancel := context.WithTimeout(p.ctx, 5*time.Second)
			defer cancel()
			calls := 0
			var request *streamRequest
			err := h.requestStreamAndWait(ctx, func() {
				request = h.streamRequest
				calls++
				if !s.CanOpenStream() || s.pendingStreamRequests() != 1 {
					t.Fatal("callback before queuing the request")
				}
				switch action {
				case "grant":
					if _, err := io.WriteString(p.commands, "+"); err != nil {
						t.Fatal(err)
					}
				case "close":
					_ = s.Close()
				case "cancel":
					cancel()
				}
			})
			if pending := s.pendingStreamRequests(); calls != 1 || pending != 0 {
				t.Fatalf("callbacks %d, pending %d", calls, pending)
			}
			if request.nextState != stateRequestStreamComplete {
				t.Fatalf("queued completion re-entered DoLoop: %v", request.nextState)
			}
			if action != "grant" {
				want := error(base.ERR_CONNECTION_CLOSED)
				if action == "cancel" {
					want = context.Canceled
				}
				if !errors.Is(err, want) || request.stream != nil || action == "cancel" && h.streamRequest != nil {
					t.Fatalf("failed request returned %v, stream %p", err, request.stream)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var st *streamHandle
			s.call(func() { st = h.ReleaseStream() })
			defer s.call(func() {
				st.Reset(core.StreamCancelled)
				st.Close()
			})
			if request.pendingStartTime.IsZero() || st.maxStreamLimitPendingDelay <= 0 {
				t.Fatal("missing stream credit wait time")
			}
			if st.ID() != 0 || request.callback != nil || h.streamRequest != nil {
				t.Fatal("queued stream not transferred")
			}
			if err := h.requestStreamAndWait(ctx, func() { calls++ }); err != nil {
				t.Fatal(err)
			}
			if h.streamRequest.nextState != stateNone || h.streamRequest.callback != nil || calls != 1 {
				t.Fatal("immediate request used the pending callback")
			}
			var next *streamHandle
			s.call(func() { next = h.ReleaseStream() })
			defer s.call(func() {
				next.Reset(core.StreamCancelled)
				next.Close()
			})
			if next.maxStreamLimitPendingDelay != 0 {
				t.Fatal("immediate stream inherited the previous request's wait time")
			}
			if next.ID() != 4 || h.streamRequest != nil {
				t.Fatal("immediate stream not transferred")
			}
		})
	}
}

func TestHTTP3PendingControlFin(t *testing.T) {
	// PendingStream processes FIN before the type is known. On promotion
	// the sequencer unblocks the buffered SETTINGS. Receiving a later FIN
	// on an already active stream is covered by TestHTTP3ConnectionErrors.
	p := startPeer(t, "pending-control-fin")
	s := p.dial(t)
	st, err := p.connect(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = echo(st, []byte("SETTINGS and FIN in the first STREAM frame")); err != nil {
		t.Fatal(err)
	}
	var received bool
	s.call(func() { received = s.SettingsReceived })
	if !received {
		t.Fatal("did not process SETTINGS on the promoted control stream")
	}
	// The original stream still owns the control stream slot.
	ce := p.expectConnectionError(t, s, "second-control", core.HTTPDuplicateUnidirectionalStream, 0x103)
	if ce.Reason != "Control stream is received twice." {
		t.Fatalf("duplicate control: %v", ce)
	}
}

func TestHTTP3UnrecognizedStream(t *testing.T) {
	// The peer resets stream 3 before writing its type. This must leave
	// the connection usable even though the error is H3_CLOSED_CRITICAL_STREAM.
	p := startPeer(t, "untyped")
	s := p.dial(t)
	ctx, cancel := context.WithTimeout(p.ctx, 4*time.Second)
	defer cancel()
	r, err := testutil.RoundTrip(ctx, s, p.request("unknown-unidirectional"))
	if err != nil {
		t.Fatal(err)
	}
	if got := headerblock.Get(r.Headers, "x-stop-sending"); got != strconv.FormatUint(0x103, 10) {
		t.Fatalf("STOP_SENDING error %q", got)
	}
	_ = r.Body.Close()
	st, err := p.connect(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = echo(st, []byte("continued after unknown stream")); err != nil {
		t.Fatal(err)
	}
}

func (s *Session) Err() (err error) {
	s.call(func() { err = s.unavailableError() })
	return
}

func (p *SessionPool) closeTestTransport(conn *core.Session) {
	p.Runner.Call(func() { conn.RequestClose(0, "Connection closed by application") })
	<-conn.Done()
}

func (s *Session) pendingStreamRequests() (n int) {
	s.call(func() { n = s.streamRequests.Len() })
	return
}

func (s *Session) CanOpenStream() bool { return s.Err() == nil }

func (s *Session) unavailableError() error {
	if s.err != nil {
		return s.err
	}
	if s.GoAwayReceived() {
		return base.ERR_CONNECTION_CLOSED
	}
	if err := s.SpdySession.Err(); err != nil {
		return protocolError(err)
	}
	return nil
}

// Tests that send requests without HttpProxyConnectJob still use a fresh
// session handle for each RequestStream/ReleaseStream pair.
func (s *Session) RequestStream(ctx context.Context, onQueued func()) (testutil.RequestStream, error) {
	var handle *SessionHandle
	s.call(func() { handle = s.createHandle() })
	if err := handle.requestStreamAndWait(ctx, onQueued); err != nil {
		s.call(handle.Close)
		return nil, err
	}
	// Expose the decoder to tests inspecting QPACK state. All socket I/O
	// still runs on the same embedded proxy socket.
	var st *testStream
	var err error
	s.call(func() {
		h := handle.ReleaseStream()
		if !h.IsOpen() {
			handle.Close()
			err = h.err
			return
		}
		st = &testStream{Stream: h.stream, streamHandle: h, sessionHandle: handle, closed: make(chan struct{})}
	})
	if err != nil {
		return nil, err
	}
	return st, nil
}

func (h *SessionHandle) requestStreamAndWait(ctx context.Context, onQueued func()) error {
	done := make(chan error, 1)
	started := make(chan error, 1)
	if !h.runner.PostTask(func() {
		started <- h.RequestStream(ctx, func(err error) { done <- err })
	}) {
		return base.ERR_CONNECTION_CLOSED
	}
	if rv := <-started; rv != base.ERR_IO_PENDING {
		return rv
	}
	if onQueued != nil {
		onQueued()
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		canceled := make(chan struct{})
		if h.runner.PostTask(func() {
			h.Close()
			close(canceled)
		}) {
			<-canceled
		}
		return ctx.Err()
	}
}

// Close is also used to abandon a session that was never activated.
func (s *Session) Close() error {
	s.call(func() { s.closeSessionOnError(net.ErrClosed, core.QUICConnectionCancelled) })
	<-s.Done()
	return nil
}
