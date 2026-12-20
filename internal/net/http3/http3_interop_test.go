package http3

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
	"github.com/metacubex/naiveproxy-go/internal/net/quic"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	qh "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/http"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

type peer struct {
	ctx          context.Context
	port, target int
	client       *ssl.QUICCryptoConfig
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
	p.client = ssl.NewClientContext(ssl.NewNaiveConfigService(), v).NewQUICCryptoConfig(map[string]struct{}{"proxy.example": {}})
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
	pool.network = socket.Network{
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
	return testutil.Request{Priority: spdy.DefaultPriority, Headers: common.Headers{
		{Name: ":method", Value: "CONNECT"}, {Name: ":authority", Value: "127.0.0.1:" + strconv.Itoa(p.target)},
		{Name: "proxy-authorization", Value: "Basic ZGVtbzpwYXNz"}, {Name: "x-test", Value: op},
	}}
}
func (p *peer) connect(s *Session, index int) (testutil.Stream, error) {
	ctx, cancel := context.WithTimeout(p.ctx, 6*time.Second)
	defer cancel()
	req := p.request("connect")
	req.Priority = spdy.Priority(index % 6)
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
		return nil, fmt.Errorf("stream %d invalid response %+v", r.Body.(*Stream).ID(), r)
	}
	return r.Body, nil
}

func echo(st testutil.Stream, data []byte) error {
	defer st.Close()
	return echoWithoutDisconnect(st, data)
}

func echoWithoutDisconnect(st testutil.Stream, data []byte) error {
	st.SetDeadline(time.Now().Add(15 * time.Second))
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
		return fmt.Errorf("read %d/%d on stream %d: %w", len(echoed), len(data), st.(*Stream).ID(), err)
	}
	if e := <-sent; e != nil {
		return e
	}
	if !bytes.Equal(echoed, data) {
		return fmt.Errorf("stream %d echo got %d bytes, want %d", st.(*Stream).ID(), len(echoed), len(data))
	}
	return nil
}

func TestHTTP3Connect(t *testing.T) {
	for _, mode := range []string{"accept", "reject", "retry"} {
		t.Run(mode, func(t *testing.T) {
			p := startPeer(t, mode)
			s := p.dial(t)
			resp, err := testutil.RoundTrip(p.ctx, s, testutil.Request{Priority: spdy.Highest, EndStream: true, Headers: common.Headers{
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
			s.mu.Lock()
			encoding, decoding := s.h3.Encoder.DynamicTableEntryReferenced(), s.h3.Decoder.DynamicTableEntryReferenced()
			maximum := s.h3.Encoder.MaximumDynamicTableCapacity()
			active := len(s.active)
			s.mu.Unlock()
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
			settings := qh.SettingsFrame{}
			if !qh.DecodeSettings(next.conn.EarlyApplicationState(), settings) || settings[qh.SettingsQpackMaxTableCapacity] != maximum {
				t.Fatalf("session ticket did not restore settings: %v", settings)
			}
			st, err := p.connect(next, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err = echo(st, bytes.Repeat([]byte("resumed"), 18000)); err != nil {
				t.Fatal(err)
			}
			if next.conn.EarlyDataAccepted() != (mode != "reject") {
				t.Fatalf("unexpected 0-RTT result: %v", next.conn.EarlyDataAccepted())
			}
		})
	}
}

func checkProxyState(t *testing.T, st testutil.Stream, wantConnected, wantIdle bool) {
	t.Helper()
	stream := st.(spdy.QUICClientStream)
	connected := stream.IsOpen()
	idle := connected && !stream.HasBytesToRead()
	if connected != wantConnected || idle != wantIdle {
		t.Fatalf("stream %d: connected=%t idle=%t, want %t %t", st.(interface{ ID() uint64 }).ID(), connected, idle, wantConnected, wantIdle)
	}
}

func TestHTTP3ContinuousPreambleRead(t *testing.T) {
	p := startPeer(t, "accept")
	for _, tc := range []struct {
		name, path string
		blocks     int
		cancel     func(*Stream) error
		wantErr    error
	}{
		{"close-stream", "/continuous.css", 12, (*Stream).Close, net.ErrClosed},
		{"close-session", "/continuous.js", 20, func(st *Stream) error { return st.session.Close() }, io.EOF},
		{"cancel-read", "/continuous.css", 12, func(st *Stream) error {
			st.raw.CancelRead(qh.StreamCancelled)
			return nil
		}, io.EOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := p.dial(t)
			resp, err := testutil.RoundTrip(p.ctx, s, testutil.Request{Priority: spdy.Highest, EndStream: true, Headers: common.Headers{
				{Name: ":method", Value: "GET"}, {Name: ":authority", Value: "proxy.example"},
				{Name: ":scheme", Value: "https"}, {Name: ":path", Value: tc.path},
			}})
			if err != nil {
				t.Fatal(err)
			}
			st := resp.Body.(*Stream)
			defer st.Close()
			_ = st.SetReadDeadline(time.Now().Add(6 * time.Second))
			// The sequencer must continue decoding through trailers even when
			// no application Read has consumed the first DATA frame yet.
			waitForStream(t, st, func(*qh.SpdyStream) bool {
				if st.trailers == nil {
					return false
				}
				it := st.trailers.Find("x-continuous")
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
			waitForStream(t, st, func(*qh.SpdyStream) bool { return st.readEOF })
			_ = st.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
			if n, err = st.Read(buf); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("read with undelivered trailers: %d %v", n, err)
			}
			_ = st.SetReadDeadline(time.Time{})
			result := make(chan error, 1)
			go func() {
				_, err := st.Read(buf)
				result <- err
			}()
			waitForStream(t, st, func(*qh.SpdyStream) bool { return st.changed != nil })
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
	st := stream.(*Stream)
	defer st.Close()
	ctx, cancel := context.WithTimeout(p.ctx, 6*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	_ = st.SetDeadline(deadline)
	// A blocked QPACK section and the beginning of DATA share one
	// sequencer block. The peer sends the insert only after our signal.
	waitForStream(t, st, func(q *qh.SpdyStream) bool {
		return q.BlockedOnDecodingHeaders() && st.raw.ReadState().FinReceived
	})
	if resp, err := st.ReadInitialHeaders(nil); err != base.ERR_IO_PENDING {
		t.Fatalf("premature response %+v: %v", resp, err)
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
	st := resp.Body.(*Stream)
	defer st.Close()
	_ = st.SetDeadline(time.Now().Add(6 * time.Second))
	waitForStream(t, st, (*qh.SpdyStream).HasBytesToRead)
	var buf [17]byte
	if _, err = io.ReadFull(st, buf[:]); err != nil || !bytes.Equal(buf[:], bytes.Repeat([]byte{'x'}, len(buf))) {
		t.Fatalf("first body bytes: %x %v", buf, err)
	}
	// A fresh ReadBody can acquire Session.mu between QUIC publishing
	// RESET_STREAM and the decoder's callback. Delay just that callback.
	resume := make(chan struct{}, 1)
	defer close(resume)
	st.raw.AttachProxyHandle(func() error {
		if st.readSideReset() {
			<-resume
		}
		return st.onTransportDataAvailable()
	})
	if _, err = st.Write([]byte("discard the unread response")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-st.raw.ReadReset():
	case <-time.After(3 * time.Second):
		t.Fatal("missing RESET_STREAM")
	}
	if n, err := st.Read(buf[:]); n != 0 || err != io.EOF {
		t.Fatalf("stale DATA after reset: %d %v", n, err)
	}
	checkProxyState(t, st, true, true)
	resume <- struct{}{}
	if _, err = st.Write([]byte("peer reset affects only reads")); err != nil {
		t.Fatal(err)
	}
}

func TestHTTP3PreambleSocketState(t *testing.T) {
	p := startPeer(t, "accept")
	s := p.dial(t)
	resp, err := testutil.RoundTrip(p.ctx, s, testutil.Request{Priority: spdy.Highest, EndStream: true, Headers: common.Headers{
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
	get := testutil.Request{Priority: spdy.Highest, EndStream: true, Headers: common.Headers{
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
	handle := st.(*Stream)
	if !handle.IsOpen() {
		t.Fatal("request detached before receiving a response")
	}
	if _, err := handle.ReadInitialHeaders(nil); err != base.ERR_IO_PENDING {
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
	if err := handle.SetPriority(spdy.Highest); err != nil {
		t.Fatalf("changing priority on detached handle: %v", err)
	}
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
	_ = st.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err = st.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("body read deadline: %v", err)
	}
	_ = st.SetWriteDeadline(time.Now().Add(-time.Second))
	if _, err = st.Write([]byte{1}); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("body write deadline: %v", err)
	}
	_ = st.SetDeadline(time.Time{})
	if _, err = testutil.RoundTrip(p.ctx, s, p.request("goaway")); !errors.Is(err, base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED) {
		t.Fatal(err)
	}
	if s.CanOpenStream() {
		t.Fatal("session still open for new streams")
	}
	if !s.IsConnected() {
		t.Fatal("GOAWAY detached the session handle")
	}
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
			st := raw.(*Stream)
			defer st.Close()
			if _, err := st.ReadInitialHeaders(nil); err != base.ERR_IO_PENDING {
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
					if st.readHeadersPending || st.headersReceived != nil {
						t.Fatal("close did not drain posted header callback")
					}
				case <-ctx.Done():
					t.Fatal("connection remained open after duplicate SETTINGS")
				}
			}
			// Early Hints runs synchronously. GOAWAY must cancel the posted
			// final-header callback only for a stream at or above its bound.
			for s.CanOpenStream() && ctx.Err() == nil {
				time.Sleep(time.Millisecond)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if !s.h3.GoAwayReceived || !st.initialHeadersArrived || st.headersDelivered != (tc.status == 200) {
				t.Fatalf("GOAWAY %v, initial headers arrived %v, delivered %v", s.h3.GoAwayReceived, st.initialHeadersArrived, st.headersDelivered)
			}
		})
	}
}

func TestHTTP3GoAwayBeforeHandleAttachment(t *testing.T) {
	p := startPeer(t, "accept")
	s := p.dial(t)
	// Suspend both opens after ID allocation and deliver a GOAWAY before
	// either HTTP/3 handle becomes visible in the active stream map.
	first, err := s.conn.TryCreateStream(new(core.StreamRequest))
	if err != nil {
		t.Fatal(err)
	}
	last, err := s.conn.TryCreateStream(new(core.StreamRequest))
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.h3.OnHttp3GoAway(last.ID())
	accepted := s.createOutgoingReliableStreamImpl(first).createHandle()
	rejected := s.createOutgoingReliableStreamImpl(last).createHandle()
	rejectedErr := rejected.err
	s.mu.Unlock()
	checkProxyState(t, accepted, true, true)
	checkProxyState(t, rejected, false, false)
	if !errors.Is(rejectedErr, base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED) ||
		!errors.Is(last.WriteErr(), base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED) {
		t.Fatalf("GOAWAY handle error %v, write error %v", rejectedErr, last.WriteErr())
	}
	if _, err = s.RequestStream(p.ctx, nil); !errors.Is(err, base.ERR_CONNECTION_CLOSED) {
		t.Fatalf("new stream after GOAWAY: %v", err)
	}
}

func TestHTTP3StaticStreamBinding(t *testing.T) {
	p := startPeer(t, "exact-static-limit")
	s := p.dial(t)
	s.mu.Lock()
	s.h3.MaybeInitializeHttp3UnidirectionalStreams(func(typ uint64) qpack.StreamWriter {
		t.Errorf("reauthorized HTTP/3 stream %d", typ)
		return nil
	}, nil)
	s.mu.Unlock()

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
			conn, err := pool.NewClientSession(udp, quic.SessionKey{}, true, p.client.ForServer("proxy.example", p.port))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			app := newClientSession(conn, nil, quic.SessionAliasKey{}, cryptoClientConfigHandle{})
			app.runner = pool.Runner
			if err := app.initialize(); err != nil {
				t.Fatal(err)
			}
			conn.StartReading()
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
		code qh.ErrorCode
		want error
	}{
		{"no-error", qh.NoError, base.ERR_CONNECTION_CLOSED},
		{"protocol-error", qh.HTTPClosedCriticalStream, base.ERR_QUIC_PROTOCOL_ERROR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := p.dial(t)
			// A completed GET still has an attached handle. Keep a second
			// request open without either FIN on the very same connection.
			response, err := testutil.RoundTrip(p.ctx, s, testutil.Request{
				Priority: spdy.Highest, EndStream: true, Headers: common.Headers{
					{Name: ":method", Value: "GET"}, {Name: ":authority", Value: "proxy.example"},
					{Name: ":scheme", Value: "https"}, {Name: ":path", Value: "/"},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			completed := response.Body.(*Stream)
			waitForStream(t, completed, func(*qh.SpdyStream) bool { return completed.raw.HasCleanFin() })
			pending, err := testutil.OpenRequest(p.ctx, s, p.request("hang"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pending.(*Stream).ReadInitialHeaders(nil); err != base.ERR_IO_PENDING {
				t.Fatal("unexpected CONNECT response")
			}
			if err = s.conn.CloseWithQuicError(uint32(tc.code), "end of test"); err != nil {
				t.Fatal(err)
			}
			<-s.Done()
			if s.IsConnected() {
				t.Fatal("session handle still attached after connection close")
			}
			if completed.isOpen() || pending.(*Stream).isOpen() {
				t.Fatal("session closure did not detach both handles")
			}
			if rv := completed.handleIOComplete(nil); (tc.code == qh.NoError && rv != nil) || (tc.code != qh.NoError && !errors.Is(rv, tc.want)) {
				t.Fatalf("completion after FIN: %v", rv)
			}
			if rv := pending.(*Stream).handleIOComplete(nil); !errors.Is(rv, base.ERR_QUIC_PROTOCOL_ERROR) {
				t.Fatalf("completion before FIN: %v", rv)
			}
			if rv := completed.handleIOComplete(io.ErrShortWrite); rv != io.ErrShortWrite {
				t.Fatalf("lost synchronous write error: %v", rv)
			}
			if !errors.Is(completed.err, tc.want) {
				t.Fatalf("stream with both FINs: %v, want %v", completed.err, tc.want)
			}
			if _, err = pending.ReadResponse(p.ctx); !errors.Is(err, base.ERR_QUIC_PROTOCOL_ERROR) {
				t.Fatalf("stream lacking FINs: %v", err)
			}
			if len(s.active) != 0 {
				t.Fatalf("active handles after shutdown: %d", len(s.active))
			}
		})
	}
}

func (p *peer) expectConnectionError(t *testing.T, s *Session, op string, code qh.ErrorCode, wire uint64) *core.ConnectionError {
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
	if !errors.As(s.conn.Err(), &ce) || ce.Remote || ce.Code != wire {
		t.Fatalf("transport error: %v", s.conn.Err())
	}
	var pe *qh.ProtocolError
	if errors.As(err, &pe) && pe.Code != code {
		t.Fatalf("protocol error: %v", pe)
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
	ce := p.expectConnectionError(t, s, "invalid-quarter-id", qh.HTTPFrameError, 0x106)
	if !ce.Application || ce.Reason != "Received HTTP Datagram with invalid quarter stream ID 1073741824" {
		t.Fatalf("unexpected DATAGRAM close %v", ce)
	}
}

func TestHTTP3ConnectionErrors(t *testing.T) {
	p := startPeer(t, "accept")
	for _, tc := range []struct {
		op   string
		code qh.ErrorCode
		wire uint64
	}{
		{"duplicate-settings", qh.HTTPInvalidFrameSequenceOnControlStream, 0x105},
		{"stop-control", qh.HTTPClosedCriticalStream, 0x104},
		{"fin-control", qh.InvalidStreamID, 0xa},
		{"second-control", qh.HTTPDuplicateUnidirectionalStream, 0x103},
		{"reset-encoder", qh.HTTPClosedCriticalStream, 0x104},
		{"invalid-priority", qh.InvalidPriorityUpdate, 0x101},
		{"bad-data", qh.HTTPInvalidFrameSequenceOnSpdyStream, 0x105},
	} {
		t.Run(tc.op, func(t *testing.T) {
			p.expectConnectionError(t, p.dial(t), tc.op, tc.code, tc.wire)
		})
	}
}

func waitForStream(t *testing.T, stream testutil.Stream, condition func(*qh.SpdyStream) bool) {
	t.Helper()
	st := stream.(*Stream)
	s := st.session
	deadline := time.Now().Add(3 * time.Second)
	for {
		s.mu.Lock()
		ready := condition(st.h3)
		err := st.err
		s.mu.Unlock()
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
	st := stream.(*Stream)
	waitForStream(t, st, func(*qh.SpdyStream) bool {
		return st.readSideReset() && st.readEOF
	})
}

func TestHTTP3Resets(t *testing.T) {
	p := startPeer(t, "trace-resets")
	s := p.dial(t)
	st, err := testutil.OpenRequest(p.ctx, s, p.request("blocked-reset"))
	if err != nil {
		t.Fatal(err)
	}
	waitForStream(t, st, (*qh.SpdyStream).BlockedOnDecodingHeaders)
	if _, err := st.(*Stream).ReadInitialHeaders(nil); err != base.ERR_IO_PENDING {
		t.Fatal("blocked headers completed early")
	}
	waitForHeaders := func() error { return os.ErrDeadlineExceeded }
	if _, err := st.(*Stream).ReadWithPendingHeaders(make([]byte, 1), waitForHeaders); err != os.ErrDeadlineExceeded {
		t.Fatalf("pending Fast Open read before reset: %v", err)
	}
	if _, err = st.Write([]byte("reset now")); err != nil {
		t.Fatal(err)
	}
	waitForReadReset(t, st)
	if _, err := st.(*Stream).ReadInitialHeaders(nil); err != base.ERR_IO_PENDING {
		t.Fatal("RESET_STREAM alone completed blocked headers")
	}
	// Handle::ReadBody checks read_side_closed() on a new read, even
	// though ReadInitialHeaders is still waiting for the other half.
	if _, err := st.(*Stream).ReadWithPendingHeaders(make([]byte, 1), waitForHeaders); err != io.EOF {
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
	stream.SetDeadline(time.Now().Add(3 * time.Second))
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
	pending := resp.Body.(*Stream)
	defer pending.Close()
	result := make(chan error, 1)
	go func() {
		_, err := pending.Read(make([]byte, 1))
		result <- err
	}()
	waitForStream(t, pending, func(*qh.SpdyStream) bool { return pending.changed != nil })
	s.mu.Lock()
	waiting := pending.changed
	s.mu.Unlock()
	if _, err = pending.Write([]byte("reset now")); err != nil {
		t.Fatal(err)
	}
	waitForReadReset(t, pending)
	select {
	case <-waiting:
		t.Fatal("RESET_STREAM alone notified a pending body read")
	default:
	}
	// A pending Handle::ReadBody is pull-based. It does not issue
	// another ReadBody on a wake-up, even if the deadline changes.
	if err := pending.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	waitForStream(t, pending, func(*qh.SpdyStream) bool { return pending.changed != nil })
	if _, err = pending.Write([]byte("stop now")); err != nil {
		t.Fatal(err)
	}
	if err = <-result; err != io.EOF {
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
	release chan struct{}
	once    sync.Once
}

func (g *writeGate) resume() { g.once.Do(func() { close(g.release) }) }
func (g *writeGate) Write(data []byte) (int, error) {
	if g.paused.Load() {
		select {
		case <-g.release:
		case <-time.After(5 * time.Second):
			return 0, os.ErrDeadlineExceeded
		}
	}
	return g.Conn.Write(data)
}
func (g *writeGate) Close() error { g.resume(); return g.Conn.Close() }

func TestHTTP3WriteTimeoutAndResume(t *testing.T) {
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
	st.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	n, err := st.Write(payload)
	if n <= 0 || n >= len(payload) || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write %d: %v", n, err)
	}
	gate.resume()
	st.SetDeadline(time.Now().Add(12 * time.Second))
	sent := make(chan error, 1)
	go func() {
		_, err := st.Write(payload[n:])
		if err == nil {
			_, err = st.Write([]byte("next frame"))
		}
		if err == nil {
			err = st.CloseWrite()
		}
		sent <- err
	}()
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
	_ = slow.SetDeadline(time.Now().Add(12 * time.Second))
	if _, err = slow.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err = slow.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	waitForStream(t, slow, (*qh.SpdyStream).HasBytesToRead)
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
			s.mu.Lock()
			n := s.conn.NumPendingStreamRequests()
			s.mu.Unlock()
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
				if n := s.conn.NumPendingStreamRequests(); n != 2 {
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
					if r.err != nil || r.st.(*Stream).ID() != uint64(4*i) {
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
			s.mu.Lock()
			pending, active := s.conn.NumPendingStreamRequests(), len(s.active)
			s.mu.Unlock()
			if pending != 0 || active != 0 || s.CanOpenStream() == goaway {
				t.Fatalf("pending %d active %d error %v", pending, active, s.Err())
			}
		})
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
			h := s.createHandle()
			ctx, cancel := context.WithTimeout(p.ctx, 5*time.Second)
			defer cancel()
			calls := 0
			var request *streamRequest
			err := h.requestStreamAndWait(ctx, func() {
				request = h.streamRequest
				calls++
				if !s.CanOpenStream() || s.conn.NumPendingStreamRequests() != 1 {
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
			if calls != 1 || s.conn.NumPendingStreamRequests() != 0 {
				t.Fatalf("callbacks %d, pending %d", calls, s.conn.NumPendingStreamRequests())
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
			st := h.ReleaseStream()
			defer st.Close()
			if st.ID() != 0 || request.callback != nil || h.streamRequest != nil {
				t.Fatal("queued stream not transferred")
			}
			if err := h.requestStreamAndWait(ctx, func() { calls++ }); err != nil {
				t.Fatal(err)
			}
			if h.streamRequest.nextState != stateNone || h.streamRequest.callback != nil || calls != 1 {
				t.Fatal("immediate request used the pending callback")
			}
			next := h.ReleaseStream()
			defer next.Close()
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
	s.mu.Lock()
	received := s.h3.SettingsReceived
	s.mu.Unlock()
	if !received {
		t.Fatal("did not process SETTINGS on the promoted control stream")
	}
	// The original stream still owns the control stream slot.
	ce := p.expectConnectionError(t, s, "second-control", qh.HTTPDuplicateUnidirectionalStream, 0x103)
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
	if got := headerblock.Get(r.Headers, "x-stop-sending"); got != strconv.FormatUint(qh.StreamCreationError, 10) {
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

func (s *Session) Done() <-chan struct{} { return s.done }

func (s *Session) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.unavailableError()
}

func (s *Session) CanOpenStream() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.unavailableError() == nil
}

func (s *Session) unavailableError() error {
	if s.err != nil {
		return s.err
	}
	if s.h3.GoAwayReceived {
		return base.ERR_CONNECTION_CLOSED
	}
	if err := s.conn.Err(); err != nil {
		return protocolError(err)
	}
	return nil
}

// Tests that send requests without HttpProxyConnectJob still use a fresh
// session handle for each RequestStream/ReleaseStream pair.
func (s *Session) RequestStream(ctx context.Context, onQueued func()) (testutil.RequestStream, error) {
	handle := s.createHandle()
	if err := handle.requestStreamAndWait(ctx, onQueued); err != nil {
		return nil, err
	}
	// Expose the decoder to tests inspecting QPACK state. All socket I/O
	// still runs on the same embedded proxy socket.
	c := handle.ReleaseStream()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !c.isOpen() {
		return nil, c.err
	}
	return c.stream, nil
}

// Observe an already attached handle. New handles detach after GOAWAY.
func (s *Session) IsConnected() bool { return (&SessionHandle{session: s}).IsConnected() }

func (h *SessionHandle) requestStreamAndWait(ctx context.Context, onQueued func()) error {
	done := make(chan error, 1)
	if !h.IsConnected() {
		return base.ERR_CONNECTION_CLOSED
	}
	started := make(chan error, 1)
	if !h.session.runner.PostTask(func() {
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
		if h.session.runner.PostTask(func() {
			h.CancelRequest()
			close(canceled)
		}) {
			<-canceled
		}
		return ctx.Err()
	}
}

// Close is also used to abandon a session that was never activated.
func (s *Session) Close() error {
	s.runner.PostTask(func() { s.closeSessionOnError(net.ErrClosed, core.QUICConnectionCancelled) })
	<-s.done
	<-s.conn.Done()
	return nil
}
