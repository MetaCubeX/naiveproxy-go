package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
)

type interopServer struct {
	runner *chromium.SingleThreadTaskRunner
	key    qcrypto.ServerID
	c      *CryptoClientConfig
	port   int
}

func echoServer(t *testing.T, options ...string) *interopServer {
	t.Helper()
	py := os.Getenv("QUICHE_AIOQUIC_PYTHON")
	if py == "" {
		t.Skip("set QUICHE_AIOQUIC_PYTHON to Python with aioquic installed")
	}
	root := filepath.Join(t.TempDir(), "root.pem")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, py, append([]string{"-B", "../../../../tools/interop/quic_peer.py", root}, options...)...)
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		input.Close()
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	})
	var port int
	if _, err := fmt.Fscanln(output, &port); err != nil {
		t.Fatal(err)
	}
	pem, err := os.ReadFile(root)
	if err != nil {
		t.Fatal(err)
	}
	v, err := cert.NewVerifier(pem)
	if err != nil {
		t.Fatal(err)
	}
	return &interopServer{runner: newTestRunner(t), key: testServerID(port), c: testClientConfigWithVerifier(v), port: port}
}

func (p *interopServer) newTransport(t *testing.T, wrap func(net.Conn) net.Conn) *Session {
	t.Helper()
	udp, err := net.Dial("udp", "127.0.0.1:"+strconv.Itoa(p.port))
	if err != nil {
		t.Fatal(err)
	}
	if wrap != nil {
		udp = wrap(udp)
	}
	s, err := newTestTransport(udp, p.runner, p.key, false, p.c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	s.StartReading()
	return s
}

func (p *interopServer) dial(t *testing.T, wrap func(net.Conn) net.Conn) *Session {
	t.Helper()
	s := p.newTransport(t, wrap)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := <-s.startCryptoConnect(ctx); err != nil {
		t.Fatal(err)
	}
	return s
}

func echoStream(st *Stream, data []byte) error {
	if err := st.testWrite(data, true); err != nil {
		return err
	}
	echoed, err := io.ReadAll(newTestStreamReader(st, 40*time.Second))
	if err != nil {
		return fmt.Errorf("read %d of %d on #%d: %w", len(echoed), len(data), st.ID(), err)
	}
	if !bytes.Equal(echoed, data) {
		return fmt.Errorf("bad echo (%d bytes, want %d) on #%d", len(echoed), len(data), st.ID())
	}
	return nil
}

func TestQUICInterop(t *testing.T) {
	for _, mode := range []string{"direct", "retry"} {
		t.Run(mode, func(t *testing.T) {
			p := echoServer(t, mode)
			s := p.dial(t, nil)
			if (s.retrySourceConnectionID != nil) != (mode == "retry") {
				t.Fatal("unexpected retry")
			}
			st, err := s.OpenStream(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if err := echoStream(st, bytes.Repeat([]byte("Hello"), 50000)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func (p *interopServer) echo(t *testing.T, s *Session, b []byte) {
	t.Helper()
	st, err := s.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := echoStream(st, b); err != nil {
		t.Fatal(err)
	}
}

func TestQUICInteropKeyUpdate(t *testing.T) {
	p := echoServer(t)
	s := p.dial(t, nil)
	p.echo(t, s, []byte("before"))
	for i := 0; i < 3; i++ {
		p.echo(t, s, []byte("key_update"))
		phase := testResult(s, func() bool { return s.framer.currentKeyPhaseBit })
		if phase != (i%2 == 0) {
			t.Fatal("key phase", phase)
		}
		p.echo(t, s, bytes.Repeat([]byte("after"), 1200))
	}
}

type earlyGate struct {
	net.Conn
	gate      chan struct{}
	firstRead bool
	dropFirst bool
}

func (g *earlyGate) Read(b []byte) (int, error) {
	if !g.firstRead {
		g.firstRead = true
		select {
		case <-g.gate:
		case <-time.After(500 * time.Millisecond):
		}
	}
	return g.Conn.Read(b)
}

func (g *earlyGate) Write(d []byte) (int, error) {
	packet := d
	q := newQuicFramer()
	q.visitor = &quicConnection{}
	for len(d) > 0 {
		r := newReader(d)
		h := packetHeader{}
		if !q.processIETFPacketHeader(&r, &h) || h.form != ietfLongHeaderPacket {
			break
		}
		if h.longPacketType == zeroRTTProtected {
			select {
			case <-g.gate:
			default:
				defer close(g.gate)
				if g.dropFirst {
					return len(packet), nil
				}
			}
			break
		}
		if !q.maybeProcessIETFLength(&r, &h) {
			break
		}
		d = q.takeTestCoalescedPacket()
	}
	return g.Conn.Write(packet)
}

func TestQUICInteropEarlyData(t *testing.T) {
	for _, mode := range []string{"accept", "reject", "retry"} {
		t.Run(mode, func(t *testing.T) {
			p := echoServer(t, mode)
			s := p.dial(t, nil)
			s.onTestSequence(func() { s.cryptoStream.SetServerApplicationStateForResumption([]byte("encoded settings")) })
			p.echo(t, s, []byte("ticket"))
			s.Close()
			gate := make(chan struct{})
			s = p.dial(t, func(c net.Conn) net.Conn { return &earlyGate{Conn: c, gate: gate} })
			s.onTestSequence(func() {
				if !s.attemptedZeroRTT || !s.GetCryptoStream().ResumptionAttempted() ||
					string(s.cryptoStream.cachedState.ApplicationState) != "encoded settings" {
					t.Error("cached settings missing from the 0-RTT attempt")
				}
			})
			p.echo(t, s, bytes.Repeat([]byte("early bytes"), 3500))
			select {
			case <-gate:
			default:
				t.Fatal("no 0-RTT packet sent")
			}
			if !testResult(s, s.OneRTTKeysAvailable) {
				t.Fatal("handshake incomplete")
			}
			if accepted := testResult(s, s.GetCryptoStream().EarlyDataAccepted); accepted != (mode != "reject") {
				t.Fatal("0-RTT outcome", accepted)
			}
			p.echo(t, s, []byte("after ticket"))
		})
	}
}

func TestQUICInteropEarlyStaticStreams(t *testing.T) {
	for _, mode := range []string{"accept", "reject"} {
		t.Run(mode, func(t *testing.T) {
			p := echoServer(t, mode)
			first := p.dial(t, nil)
			first.onTestSequence(func() { first.cryptoStream.SetServerApplicationStateForResumption([]byte("settings")) })
			p.echo(t, first, []byte("ticket"))
			_ = first.Close()

			gate := make(chan struct{})
			s := p.dial(t, func(c net.Conn) net.Conn {
				// Drop the first 0-RTT datagram, regardless of whether
				// the new connection accepts or rejects early data.
				return &earlyGate{Conn: c, gate: gate, dropFirst: true}
			})

			waiting := make(map[uint32][]byte)
			for i, st := range testStaticStreams(s) {
				id := uint32(2 + i*4)
				data := []byte{[3]byte{0, 3, 2}[i], byte(id)}
				if st.ID() != id {
					t.Fatalf("stream %d got %d", id, st.ID())
				}
				if err := st.testWrite(data, false); err != nil {
					t.Fatal(err)
				}
				waiting[id+1] = data
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			for id := range waiting {
				echo, err := s.waitForTestStream(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				var got [2]byte
				if _, err := io.ReadFull(newTestStreamReader(echo, 2*time.Second), got[:]); err != nil || !bytes.Equal(got[:], waiting[echo.ID()]) {
					t.Fatalf("echo stream %d: %x, %v", echo.ID(), got, err)
				}
			}
			select {
			case <-gate:
			default:
				t.Fatal("no dropped 0-RTT datagram")
			}
			if accepted := testResult(s, s.GetCryptoStream().EarlyDataAccepted); accepted != (mode == "accept") {
				t.Fatalf("0-RTT outcome: %v", accepted)
			}
		})
	}
}

type lossyConn struct {
	net.Conn
	rd, wr     int
	recv, send []byte
}

func (c *lossyConn) Write(data []byte) (int, error) {
	c.wr++
	switch {
	case c.wr == 1 || c.wr%19 == 0:
		return len(data), nil
	case c.wr%23 == 0 && c.send == nil:
		c.send = bytes.Clone(data)
		return len(data), nil
	case c.wr%43 == 0:
		c.Conn.Write(data)
	case c.wr%71 == 0:
		data = bytes.Clone(data)
		data[len(data)-1] ^= 1
	}
	n, err := c.Conn.Write(data)
	if c.send != nil {
		c.Conn.Write(c.send)
		c.send = nil
	}
	return n, err
}

func (c *lossyConn) Read(data []byte) (int, error) {
	for {
		if c.recv != nil {
			n := copy(data, c.recv)
			c.recv = nil
			return n, nil
		}
		n, err := c.Conn.Read(data)
		if err != nil || n == 0 {
			return n, err
		}
		c.rd++
		switch {
		case c.rd == 1 || c.rd%29 == 0:
			continue
		case c.rd%17 == 0:
			c.recv = bytes.Clone(data[:n])
			return c.Conn.Read(data)
		case c.rd%53 == 0:
			c.recv = bytes.Clone(data[:n])
		case c.rd%109 == 0:
			data[n-1] ^= 1
		}
		return n, nil
	}
}

func TestQUICInteropLoss(t *testing.T) {
	p := echoServer(t)
	s := p.dial(t, func(c net.Conn) net.Conn { return &lossyConn{Conn: c} })
	b := make([]byte, 1<<20)
	rand.New(rand.NewSource(84)).Read(b)
	p.echo(t, s, b)
	p.echo(t, s, []byte("second request"))
}

func TestQUICInteropFlowControl(t *testing.T) {
	if testing.Short() {
		t.Skip("bulk transfers")
	}
	p := echoServer(t)
	s := p.dial(t, nil)
	sizes := []int{7 << 20, 4 << 20, 3 << 20, 2 << 20, 1 << 20, 65535, 3111, 1, 0}
	results := make(chan error, len(sizes))
	for i, n := range sizes {
		st, err := s.OpenStream(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		s.onTestSequence(func() { st.SetPriority(HttpStreamPriority{int32(i % 8), i%2 == 1}) })
		go func(st *Stream, size int) {
			b := make([]byte, size)
			rand.New(rand.NewSource(int64(size))).Read(b)
			results <- echoStream(st, b)
		}(st, n)
	}
	for range sizes {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	s.onTestSequence(func() {
		if s.flowController.bytesSent < 17<<20 || s.flowController.bytesConsumed != s.flowController.bytesSent || s.flowController.receiveWindowOffset <= 15<<20 {
			t.Errorf("flow %+v", s.flowController)
		}
	})
}

// The echo peer grants additional unidirectional streams for testing
// transport control frames. Chromium creates only the static HTTP/3 streams.
func (s *Session) openTestUniStream(ctx context.Context) (stream *Stream, err error) {
	s.onTestSequence(func() {
		if err = ctx.Err(); err != nil {
			return
		}
		if s.err != nil {
			err = s.err
			return
		}
		if !s.ietfStreamIDManager.canOpenNextOutgoingUnidirectionalStream() {
			err = errors.New("echo peer did not grant a unidirectional stream")
			return
		}
		stream = newStream(s.getNextOutgoingUnidirectionalStreamID(), s, false)
		s.ActivateStream(stream)
	})
	return
}

// The raw echo peer reflects each client stream on a known server ID.
// Observe actual peer-created streams without preallocating IDs or
// adding a second accept queue to QuicSession.
func (s *Session) waitForTestStream(ctx context.Context, id uint32) (*Stream, error) {
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		var st *Stream
		var err error
		s.onTestSequence(func() { st, err = s.streamMap[id], s.err })
		if st != nil || err != nil {
			return st, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-s.done:
			return nil, s.Err()
		case <-tick.C:
		}
	}
}

func TestQUICInteropControls(t *testing.T) {
	p := echoServer(t)
	s := p.dial(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	w, err := s.openTestUniStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("settings"), 4096)
	if err = w.testWrite(data, true); err != nil {
		t.Fatal(err)
	}
	r, err := s.waitForTestStream(ctx, 15)
	if err != nil {
		t.Fatal(err)
	}
	// IDs 2, 6, 10 are reserved for HTTP/3. The echo peer uses the next
	// server-initiated stream ID corresponding to the client stream.
	if r.ID() != 15 || w.ID() != 14 {
		t.Fatal("bad uni ids")
	}
	if err := r.waitForTestState(ctx, func() bool {
		return r.finReceived && r.sequencer.numBytesBuffered() == uint64(len(data))
	}); err != nil {
		t.Fatal(err)
	}
	got := peekTestMessage(t, r, len(data))

	if !bytes.Equal(data, got) || !testResult(s, r.FinReceived) {
		t.Fatal("bad uni echo")
	}
	consumed := testResult(s, func() uint64 { return r.flowController.bytesConsumed })
	if consumed != 0 {
		t.Fatal("premature consumption", consumed)
	}
	s.onTestSequence(func() {
		r.sequencer.MarkConsumed(103)
		r.sequencer.MarkConsumed(uint64(len(data) - 103))
		consumed = r.flowController.bytesConsumed
	})
	if consumed != uint64(len(data)) {
		t.Fatal("incorrect consumed", consumed)
	}
	// Deterministically reorder stream IDs as in a lost 0-RTT datagram:
	// the first control bytes arrive after a later unidirectional stream.
	control := testStaticStreams(s)[0]

	if err = control.testWrite([]byte("late"), false); err != nil {
		t.Fatal(err)
	}
	late, err := s.waitForTestStream(ctx, 3)
	if err != nil {
		t.Fatal(err)
	}
	var echo [4]byte
	if _, err := io.ReadFull(newTestStreamReader(late, time.Second), echo[:]); err != nil || late.ID() != 3 || string(echo[:]) != "late" {
		t.Fatal("out-of-order unidirectional stream", late.ID(), echo, err)
	}
	w, err = s.openTestUniStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.testWrite([]byte("stop"), false); err != nil {
		t.Fatal(err)
	}
	if err := w.waitForTestState(ctx, func() bool { return w.writeSideClosed }); err != nil {
		t.Fatal(err)
	}
	var se *StreamError
	s.onTestSequence(func() {
		if !w.rstSent || w.streamError != resetErrorFromIETF(0x112) {
			t.Error("stop", w.streamError)
		}
	})
	st, err := s.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.testWrite([]byte("reset"), true); err != nil {
		t.Fatal(err)
	}
	if _, err = newTestStreamReader(st, time.Second).Read(got); !errors.As(err, &se) || se.Code != 0x113 || !se.Remote {
		t.Fatal("reset", err)
	}
	p.echo(t, s, []byte("after resets"))
}

func TestQUICInteropPeerVerification(t *testing.T) {
	p := echoServer(t)
	udp, err := net.Dial("udp", "127.0.0.1:"+strconv.Itoa(p.port))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	key := qcrypto.NewServerID("another.example", uint16(p.port))
	s, err := dialTestClient(t, ctx, udp, key, p.c)
	if s != nil {
		s.Close()
		t.Fatal("accepted wrong proxy certificate")
	}
	var ce *ConnectionError
	if !errors.As(err, &ce) || ce.Code < 0x100 || ce.Code > 0x1ff || ce.Remote || ce.Application || ce.Unwrap() == nil {
		t.Fatal("verification error not propagated", err)
	}
	if _, err := udp.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("failed handshake left socket open: %v", err)
	}
	p.echo(t, p.dial(t, nil), []byte("usable"))
}

func TestQUICInteropOversize(t *testing.T) {
	p := echoServer(t)
	s := p.dial(t, nil)
	st, err := s.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Naive enables ReadMultiple. A truncated datagram fails the read
	// on this path, even if the next datagram is a valid reply.
	err = echoStream(st, []byte("oversize"))
	var ce *ConnectionError
	if !errors.As(err, &ce) || ce.Remote || ce.internal != qPacketReadError || ce.Reason != "net::ERR_MSG_TOO_BIG" {
		t.Fatalf("expected a local packet read error, got %v", err)
	}
	p.echo(t, p.dial(t, nil), []byte("usable"))
}

type stallWriter struct {
	net.Conn
	stall   chan struct{}
	entered chan struct{}
	unblock chan struct{}
}

func (w *stallWriter) Write(b []byte) (int, error) {
	select {
	case <-w.stall:
		select {
		case <-w.entered:
		default:
			close(w.entered)
		}
		<-w.unblock
		return 0, net.ErrClosed
	default:
		return w.Conn.Write(b)
	}
}

func (w *stallWriter) Close() error {
	select {
	case <-w.unblock:
	default:
		close(w.unblock)
	}
	return w.Conn.Close()
}

func (w *stallWriter) SetWriteDeadline(time.Time) error { return nil }

func TestQUICInteropBlockedWriteShutdown(t *testing.T) {
	p := echoServer(t)
	w := &stallWriter{stall: make(chan struct{}), entered: make(chan struct{}), unblock: make(chan struct{})}
	s := p.dial(t, func(c net.Conn) net.Conn { w.Conn = c; return w })
	st, err := s.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	close(w.stall)
	if err = st.testWrite(make([]byte, 8192), false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("waiting for datagram")
	}
	s.onTestSequence(func() { s.closeConnection(qInternalError, "test", sendConnectionClosePacket) })
	select {
	case <-s.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("blocked UDP write hung shutdown")
	}
	if err := st.testWrite([]byte{1}, false); err == nil {
		t.Fatal("transport error lost during shutdown")
	}
}
