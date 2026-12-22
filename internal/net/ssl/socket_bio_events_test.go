package ssl

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

type pendingSocketWrite struct {
	data     []byte
	complete func(int, error)
}

type bufferedTransport struct {
	net.Conn
	r        *bufio.Reader
	requests []int
}

func (s *bufferedTransport) Reader() *bufio.Reader { return s.r }
func (s *bufferedTransport) Buffered() int         { return s.r.Buffered() }
func (s *bufferedTransport) Read(p []byte) (int, error) {
	s.requests = append(s.requests, len(p))
	return s.r.Read(p)
}

func TestSocketBIOBufferedRead(t *testing.T) {
	raw := &bufferedTransport{r: bufio.NewReader(bytes.NewBufferString("!cached-input"))}
	if _, err := raw.r.ReadByte(); err != nil {
		t.Fatal(err)
	}
	c := newSocket(t, raw)
	c.completedConnect = true
	if !c.IsConnected() || c.IsConnectedAndIdle() || len(raw.requests) != 0 {
		t.Fatal("transport state check missed or consumed buffered input")
	}
	var out [12]byte
	if n, err := c.transportAdapter.Read(out[:5]); n != 5 || err != nil || c.transportAdapter.readResult == int(base.ERR_IO_PENDING) {
		t.Fatal(n, err)
	}
	if c.IsConnectedAndIdle() || raw.Buffered() != 0 {
		t.Fatal("BIO data was not considered after draining the host buffer")
	}
	if n, err := c.transportAdapter.Read(out[5:]); n != 7 || err != nil || c.transportAdapter.readResult == int(base.ERR_IO_PENDING) {
		t.Fatal(n, err)
	}
	if string(out[:]) != "cached-input" || len(raw.requests) != 1 || raw.requests[0] != len(out) {
		t.Fatalf("buffered read %q, requests %v", out, raw.requests)
	}
	if !c.IsConnectedAndIdle() {
		t.Fatal("drained transport and BIO reported busy")
	}
}

func TestSocketBIOBufferedIdleProbe(t *testing.T) {
	raw := &bufferedTransport{r: bufio.NewReader(bytes.NewBufferString("!abc"))}
	if _, err := raw.r.ReadByte(); err != nil {
		t.Fatal(err)
	}
	c := newSocket(t, raw)
	c.completedConnect, c.peekComplete = true, true
	c.ObserveIdleTransport()
	c.ObserveIdleTransport()
	if len(raw.requests) != 1 || raw.requests[0] != 1 || len(c.transportAdapter.readBuffer) != 1 || c.IsConnectedAndIdle() {
		t.Fatal("expected one retained byte", raw.requests, c.transportAdapter.readResult)
	}
	var out [3]byte
	if n, err := io.ReadFull(c.transportAdapter, out[:]); n != 3 || err != nil || string(out[:]) != "abc" {
		t.Fatal("probe consumed input", n, err, out)
	}
	if !c.IsConnectedAndIdle() {
		t.Fatal("idle after draining the probe and transport")
	}
}

type pendingThenEOFSocket struct {
	net.Conn
	ready func(error)
}

func (s *pendingThenEOFSocket) ReadIfReady(_ []byte, ready func(error)) (int, error) {
	if s.ready != nil {
		return 0, io.EOF
	}
	s.ready = ready
	return 0, nil
}

func TestSocketBIOReadIfReadyEOF(t *testing.T) {
	raw := new(pendingThenEOFSocket)
	c := newSocket(t, raw)
	var buf [1]byte
	if n, err := c.transportAdapter.Read(buf[:]); n != 0 || err != bssl.ErrWantRead || c.transportAdapter.readResult != int(base.ERR_IO_PENDING) {
		t.Fatal(n, err)
	}
	raw.ready(nil)
	c.syncEvents()
	if n, err := c.transportAdapter.Read(buf[:]); n != 0 || err != io.EOF || c.transportAdapter.readResult == int(base.ERR_IO_PENDING) {
		t.Fatal(n, err)
	}
}

// Complete reads and writes only when the test delivers a socket event.
type scriptedSocket struct {
	net.Conn
	readable   chan func(error)
	writes     chan pendingSocketWrite
	writeError error
}

func scriptedTransport() *scriptedSocket {
	return &scriptedSocket{readable: make(chan func(error), 1), writes: make(chan pendingSocketWrite, 1)}
}

func (s *scriptedSocket) ReadIfReady(_ []byte, ready func(error)) (int, error) {
	s.readable <- ready
	return 0, nil
}

func (s *scriptedSocket) WriteAsync(p []byte, complete func(int, error)) (int, error) {
	if s.writeError != nil {
		return 0, s.writeError
	}
	s.writes <- pendingSocketWrite{p, complete}
	return 0, nil
}

func (s *scriptedSocket) Close() error { return nil }

func waitSocketEvent[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case event := <-ch:
		return event
	case <-time.After(5 * time.Second):
		t.Fatal("socket operation did not complete")
	}
	var zero T
	return zero
}

// Check both the caller's accepted prefix and the actual host slices while
// completing a pending socket write a few bytes at a time. Appends must
// never alter the already submitted view, even after the ring wraps around.
func TestSocketBIOWriteRing(t *testing.T) {
	const size = defaultOpenSSLBufferSize
	raw := scriptedTransport()
	c := newSocket(t, raw)
	defer c.Close()
	a := c.transportAdapter
	random := rand.New(rand.NewSource(178))
	in := make([]byte, size+1)
	queued := make([]byte, 0, size)
	var current pendingSocketWrite
	wraps, full, partial := 0, 0, 0
	for step := 0; step < 4096 || len(queued) > 0; step++ {
		if step < 4096 && (len(queued) == 0 || random.Intn(3) != 0) {
			n := 1 + random.Intn(len(in))
			random.Read(in[:n])
			want := size - len(queued)
			if n < want {
				want = n
			}
			got, err := a.Write(in[:n])
			if got != want || want == 0 && err != bssl.ErrWantWrite || want != 0 && err != nil {
				t.Fatalf("step %d write %d got %d, %v want %d", step, n, got, err, want)
			}
			if want == 0 {
				full++
			}
			queued = append(queued, in[:got]...)
			for i := 0; i < got; i++ {
				in[i] ^= 0xff
			}
		} else {
			n := len(current.data)
			if step < 4096 && n > 1 && random.Intn(2) == 0 {
				n = 1 + random.Intn(n-1)
				partial++
			}
			queued = queued[n:]
			current.complete(n, nil)
			c.syncEvents()
			current = pendingSocketWrite{}
		}
		if a.writeBufferUsed != len(queued) || (a.writeError == base.ERR_IO_PENDING) != (len(queued) > 0) {
			t.Fatalf("step %d: used=%d writing=%v, want %d", step, a.writeBufferUsed, a.writeError == base.ERR_IO_PENDING, len(queued))
		}
		if len(queued) == 0 {
			if a.writeBuffer != nil || a.writeOffset != 0 {
				t.Fatal("empty ring retained storage")
			}
			continue
		}
		if current.data == nil {
			current = waitSocketEvent(t, raw.writes)
			want := len(queued)
			if span := size - a.writeOffset; want > span {
				want = span
				wraps++
			}
			if len(current.data) != want || cap(current.data) != want {
				t.Fatalf("step %d wrong host slice %d/%d want %d", step, len(current.data), cap(current.data), want)
			}
		}
		if !bytes.HasPrefix(queued, current.data) {
			t.Fatalf("step %d: socket bytes changed", step)
		}
	}
	if wraps == 0 || full == 0 || partial == 0 {
		t.Fatalf("no coverage wraps=%d full=%d partial=%d", wraps, full, partial)
	}
}

func TestSocketBIOLateWriteFailure(t *testing.T) {
	fail := errors.New("write failed")
	for _, synchronous := range []bool{true, false} {
		raw := scriptedTransport()
		c := newSocket(t, raw)
		a := c.transportAdapter
		var data [1]byte
		notified := make(chan error, 1)
		c.userReadCallback = func(_ int, err error) { notified <- err }
		if _, err := a.Read(data[:]); err != bssl.ErrWantRead {
			t.Fatal(err)
		}
		if a.readBuffer != nil || a.readResult != int(base.ERR_IO_PENDING) {
			t.Fatal("ReadIfReady must not retain the read buffer")
		}
		if synchronous {
			raw.writeError = fail
		}
		if n, err := a.Write([]byte("last bytes")); n != 10 || err != nil {
			t.Fatal(n, err)
		}
		if !synchronous {
			waitSocketEvent(t, raw.writes).complete(0, fail)
		}
		if err := waitSocketEvent(t, notified); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Read(data[:]); err != fail {
			t.Fatalf("read missed write error: %v", err)
		}
		if _, err := a.Write(data[:]); err != fail {
			t.Fatalf("write missed previous error: %v", err)
		}
		if a.writeBuffer != nil {
			t.Fatal("failed write retained ring")
		}
		waitSocketEvent(t, raw.readable)(io.EOF)
		c.syncEvents()
		if _, err := a.Read(data[:]); err != io.EOF {
			t.Fatalf("socket read error should win: %v", err)
		}
		_ = c.Close()
	}
}

// OnSocketWriteComplete only wakes a pending read for its own failure.
// A subsequent synchronous failure in SocketWrite is stored in the BIO.
// If the ring was full, OnWriteReady still retries all pending operations.
func TestSocketBIOFailureInNextWrite(t *testing.T) {
	for _, size := range []int{2, defaultOpenSSLBufferSize} {
		raw := scriptedTransport()
		c := newSocket(t, raw)
		a := c.transportAdapter
		var data [1]byte
		notified := make(chan error, 1)
		c.userReadCallback = func(_ int, err error) { notified <- err }
		if _, err := a.Read(data[:]); err != bssl.ErrWantRead {
			t.Fatal(err)
		}
		if n, err := a.Write(make([]byte, size)); n != size || err != nil {
			t.Fatal(n, err)
		}
		write := waitSocketEvent(t, raw.writes)
		raw.writeError = io.ErrClosedPipe
		write.complete(1, nil)
		c.syncEvents()
		if called := len(notified) != 0; called != (size == defaultOpenSSLBufferSize) {
			t.Fatalf("ring usage %d, read notification delivered %t", size, called)
		}
		if a.writeError != io.ErrClosedPipe || a.writeBuffer != nil || a.readResult != int(base.ERR_IO_PENDING) {
			t.Fatalf("ring usage %d, missing synchronous write failure or outstanding read", size)
		}
		waitSocketEvent(t, raw.readable)(io.EOF)
		c.syncEvents()
		if err := waitSocketEvent(t, notified); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Read(data[:]); err != io.EOF {
			t.Fatalf("pending read did not win over write failure: %v", err)
		}
		_ = c.Close()
	}
}

func TestSocketBIOWriteEOFDuringRead(t *testing.T) {
	for _, writeErr := range []error{io.EOF, io.ErrUnexpectedEOF} {
		raw := &socketBIOTestTransport{finalErr: io.EOF}
		a := newSocket(t, raw).transportAdapter
		a.readResult, a.writeError = int(base.ERR_IO_PENDING), writeErr
		var data [1]byte
		if n, err := a.Read(data[:]); n != 0 || err != base.ERR_CONNECTION_CLOSED {
			t.Fatalf("write-side %v reached TLS input as %d, %v", writeErr, n, err)
		}
		if n, err := a.Write(data[:]); n != 0 || err != writeErr {
			t.Fatalf("lost write result: %d, %v", n, err)
		}
		raw.buf.WriteByte(42)
		// Complete the already pending read after the write failure.
		a.readBuffer = new(socketBuffer)[:]
		a.handleSocketReadResult(a.socket.ReadIfReady(a.readBuffer, a.readIfReadyCallback))
		if n, err := a.Read(data[:]); n != 1 || err != nil || data[0] != 42 {
			t.Fatalf("lost pending input: %d, %v, %d", n, err, data[0])
		}
		if n, err := a.Read(data[:]); n != 0 || err != io.EOF || raw.readCalls != 1 {
			t.Fatalf("lost read EOF: %d, %v, reads=%d", n, err, raw.readCalls)
		}
	}
}

func TestSocketBIOReadBeforeWriteError(t *testing.T) {
	raw := scriptedTransport()
	c := newSocket(t, raw)
	defer c.Close()
	a := c.transportAdapter
	buf := new(socketBuffer)
	copy(buf[:], "input")
	a.readBuffer = buf[:]
	a.handleSocketReadResult(5, nil)
	if _, err := a.Write([]byte("out")); err != nil {
		t.Fatal(err)
	}
	waitSocketEvent(t, raw.writes).complete(0, io.ErrClosedPipe)
	c.syncEvents()
	var b [8]byte
	if n, err := a.Read(b[:]); err != nil || string(b[:n]) != "input" {
		t.Fatal(n, err)
	}
	if _, err := a.Read(b[:]); err != io.ErrClosedPipe {
		t.Fatal(err)
	}
}

func TestSocketBIOPartialWriteError(t *testing.T) {
	raw := scriptedTransport()
	c := newSocket(t, raw)
	defer c.Close()
	a := c.transportAdapter
	if n, err := a.Write([]byte("abcdef")); n != 6 || err != nil {
		t.Fatal(n, err)
	}
	first := waitSocketEvent(t, raw.writes)
	first.complete(2, os.ErrDeadlineExceeded)
	c.syncEvents()
	if n, err := a.Write([]byte("unsent")); n != 0 || err != os.ErrDeadlineExceeded {
		t.Fatal(n, err)
	}
	if a.writeBufferUsed != 0 || a.writeBuffer != nil || len(raw.writes) != 0 {
		t.Fatal("transport error retained or resubmitted ciphertext")
	}
}

func TestSocketBIOCloseInFlight(t *testing.T) {
	raw := scriptedTransport()
	c := newSocket(t, raw)
	a := c.transportAdapter
	if _, err := a.Write([]byte("still owned")); err != nil {
		t.Fatal(err)
	}
	pending := waitSocketEvent(t, raw.writes)
	if _, err := a.Read(make([]byte, 1)); err != bssl.ErrWantRead {
		t.Fatal(err)
	}
	wake := waitSocketEvent(t, raw.readable)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if string(pending.data) != "still owned" {
		t.Fatal("closed socket released an in-flight host buffer")
	}
	wake(io.EOF)
	c.syncEvents()
	pending.complete(len(pending.data), nil)
	c.syncEvents()
	if a.writeBuffer != nil || a.readBuffer != nil {
		t.Fatal("late completion retained buffers")
	}
}

type cancellationSocket struct {
	net.Conn
	writeStarted, readStarted chan struct{}
	readDone, writeDone       chan struct{}
	writeOnce, readOnce       sync.Once
	noDeadline                bool
	closes                    int
}

func (s *cancellationSocket) Write(p []byte) (int, error) {
	s.writeOnce.Do(func() { close(s.writeStarted) })
	if s.writeDone != nil {
		defer close(s.writeDone)
	}
	return s.Conn.Write(p)
}

func (s *cancellationSocket) Read(p []byte) (int, error) {
	s.readOnce.Do(func() { close(s.readStarted) })
	if s.readDone != nil {
		defer close(s.readDone)
	}
	return s.Conn.Read(p)
}

func (s *cancellationSocket) Close() error {
	s.closes++
	return s.Conn.Close()
}

func (s *cancellationSocket) SetDeadline(t time.Time) error {
	if s.noDeadline {
		return errors.New("no deadline support")
	}
	return s.Conn.SetDeadline(t)
}

// A peer can reply while ClientHello is still queued. Both directions
// must progress independently, even on an unbuffered transport.
func TestSocketBIOHandshakeFullDuplex(t *testing.T) {
	for _, mode := range []string{"alert", "write_timeout", "read_timeout", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			a, b := net.Pipe()
			defer b.Close()
			raw := &cancellationSocket{
				Conn:         a,
				writeStarted: make(chan struct{}), readStarted: make(chan struct{}),
				readDone: make(chan struct{}), writeDone: make(chan struct{}),
			}
			client := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache())
			c := client.CreateSSLClientSocket(&base.HostStream{Conn: raw}, base.HostPortPair{Host: "proxy.example", Port: 443}, client.testSocketConfig(false))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := c.startConnect(ctx)
			waitSocketEvent(t, raw.writeStarted)
			waitSocketEvent(t, raw.readStarted)
			var want error
			switch mode {
			case "alert":
				if err := b.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, err := b.Write([]byte{21, 3, 3, 0, 2, 2, bssl.SSL_AD_HANDSHAKE_FAILURE}); err != nil {
					t.Fatal(err)
				}
				want = bssl.SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO
			case "write_timeout":
				if err := raw.SetWriteDeadline(time.Now()); err != nil {
					t.Fatal(err)
				}
				want = os.ErrDeadlineExceeded
			case "read_timeout":
				if err := raw.SetReadDeadline(time.Now()); err != nil {
					t.Fatal(err)
				}
				want = os.ErrDeadlineExceeded
			case "cancel":
				cancel()
				want = context.Canceled
			}
			if err := waitSocketEvent(t, done); !errors.Is(err, want) {
				t.Fatalf("Connect = %v, want %v", err, want)
			}
			c.closeForTest()
			waitSocketEvent(t, raw.readDone)
			waitSocketEvent(t, raw.writeDone)
			if raw.closes != 1 || c.alertPending {
				t.Fatalf("closes=%d, waited for local alert=%v", raw.closes, c.alertPending)
			}
		})
	}
}

func TestSocketBIOHandshakeCancellation(t *testing.T) {
	for _, duringRead := range []bool{false, true} {
		for _, noDeadline := range []bool{false, true} {
			a, b := net.Pipe()
			if err := b.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			raw := &cancellationSocket{Conn: a, writeStarted: make(chan struct{}), readStarted: make(chan struct{}), noDeadline: noDeadline}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			go func() {
				_, err := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache()).Connect(ctx, raw, "proxy.example", 443)
				done <- err
			}()
			waitSocketEvent(t, raw.writeStarted)
			if duringRead {
				if _, err := b.Read(make([]byte, defaultOpenSSLBufferSize)); err != nil {
					t.Fatal(err)
				}
				waitSocketEvent(t, raw.readStarted)
			}
			cancel()
			if err := waitSocketEvent(t, done); !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
			if raw.closes != 1 {
				t.Fatalf("canceled handshake closed transport %d times", raw.closes)
			}
			_ = b.Close()
		}
	}
}

type fatalAlertSocket struct {
	net.Conn
	deadlines int
	started   chan struct{}
}

func (s *fatalAlertSocket) Write(p []byte) (int, error) {
	if s.started != nil && p[0] == 21 {
		close(s.started)
	}
	return s.Conn.Write(p)
}

func (s *fatalAlertSocket) SetWriteDeadline(time.Time) error {
	s.deadlines++
	return errors.New("write deadlines unavailable")
}

func TestSocketBIOFatalAlertWithoutWriteDeadline(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if err := b.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	raw := &fatalAlertSocket{Conn: a}
	done := make(chan error, 1)
	go func() {
		_, err := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache()).Connect(context.Background(), raw, "proxy.example", 443)
		done <- err
	}()
	if _, err := b.Read(make([]byte, defaultOpenSSLBufferSize)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte{23, 3, 3, 0, 0}); err != nil {
		t.Fatal(err)
	}
	var alert [7]byte
	if _, err := io.ReadFull(b, alert[:]); err != nil {
		t.Error(err)
	}
	if err := waitSocketEvent(t, done); !errors.Is(err, bssl.SSL_R_UNEXPECTED_RECORD) {
		t.Fatalf("unexpected handshake error %v", err)
	}
	if raw.deadlines != 0 || alert != [7]byte{21, 3, 1, 0, 2, 2, bssl.SSL_AD_UNEXPECTED_MESSAGE} {
		t.Fatalf("write deadlines=%d alert=%x", raw.deadlines, alert)
	}
}

func TestSocketBIOFatalAlertBlocked(t *testing.T) {
	for _, cancelNow := range []bool{false, true} {
		a, b := net.Pipe()
		raw := &fatalAlertSocket{Conn: a, started: make(chan struct{})}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache()).Connect(ctx, raw, "proxy.example", 443)
			done <- err
		}()
		if err := b.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Read(make([]byte, defaultOpenSSLBufferSize)); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Write([]byte{23, 3, 3, 0, 0}); err != nil {
			t.Fatal(err)
		}
		waitSocketEvent(t, raw.started)
		var want error = bssl.SSL_R_UNEXPECTED_RECORD
		if cancelNow {
			cancel()
			want = context.Canceled
		}
		err := waitSocketEvent(t, done)
		cancel()
		a.Close()
		b.Close()
		if !errors.Is(err, want) || raw.deadlines != 0 {
			t.Fatalf("blocked alert: %v (want %v), write deadlines=%d", err, want, raw.deadlines)
		}
	}
}

type queuedAlertSocket struct {
	*fatalAlertSocket
	queued pendingSocketWrite
}

func (s *queuedAlertSocket) ReadIfReady(p []byte, _ func(error)) (int, error) {
	return copy(p, []byte{23, 3, 3, 0, 0}), nil
}

func (s *queuedAlertSocket) WriteAsync(p []byte, cb func(int, error)) (int, error) {
	if p[0] != 21 {
		return len(p), nil
	}
	s.queued = pendingSocketWrite{p, cb}
	return 0, nil
}

func TestSocketBIOFatalAlertAsyncCompletion(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	raw := &queuedAlertSocket{fatalAlertSocket: &fatalAlertSocket{Conn: a}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache()).Connect(ctx, raw, "proxy.example", 443)
	if !errors.Is(err, bssl.SSL_R_UNEXPECTED_RECORD) || raw.deadlines != 0 || !bytes.Equal(raw.queued.data, []byte{21, 3, 1, 0, 2, 2, bssl.SSL_AD_UNEXPECTED_MESSAGE}) {
		t.Fatalf("error=%v write deadlines=%d queued=%x", err, raw.deadlines, raw.queued.data)
	}
	raw.queued.complete(len(raw.queued.data), nil)
}

func TestSocketBIOCloseDuringConnect(t *testing.T) {
	for _, duringRead := range []bool{false, true} {
		a, b := net.Pipe()
		raw := &cancellationSocket{Conn: a, writeStarted: make(chan struct{}), readStarted: make(chan struct{})}
		client := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache())
		conn := client.CreateSSLClientSocket(&base.HostStream{Conn: raw}, base.HostPortPair{Host: "proxy.example", Port: 443}, client.testSocketConfig(false))
		ctx, cancel := context.WithCancel(context.Background())
		done := conn.startConnect(ctx)
		waitSocketEvent(t, raw.writeStarted)
		if duringRead {
			if _, err := b.Read(make([]byte, defaultOpenSSLBufferSize)); err != nil {
				t.Fatal(err)
			}
			waitSocketEvent(t, raw.readStarted)
		}
		conn.closeForTest()
		if len(done) != 0 || conn.userConnectCallback != nil {
			t.Errorf("read=%v, Disconnect ran or retained Connect callback", duringRead)
		}
		cancel()
		_ = b.Close()
		if raw.closes != 1 {
			t.Errorf("read=%v, transport closed %d times", duringRead, raw.closes)
		}
	}
}

func TestSocketBIODisconnectDropsReadiness(t *testing.T) {
	for _, before := range []bool{true, false} {
		raw := scriptedTransport()
		c := newSocket(t, raw)
		calls := 0
		c.userReadCallback = func(_ int, err error) {
			calls++
			if err != nil || c.userReadCallback != nil {
				t.Error("readiness did not clear its one-shot callback before dispatch")
			}
			if err := c.Close(); err != nil {
				t.Error(err)
			}
		}
		if _, err := c.transportAdapter.Read(make([]byte, 1)); err != bssl.ErrWantRead {
			t.Fatal(err)
		}
		wake := waitSocketEvent(t, raw.readable)
		if _, err := c.transportAdapter.Write(make([]byte, defaultOpenSSLBufferSize)); err != nil {
			t.Fatal(err)
		}
		write := waitSocketEvent(t, raw.writes)
		want := 1
		if before {
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			want = 0
		}
		// A full ring wakes OnWriteReady. Its read callback can close the
		// socket before OnSocketWriteComplete checks the read side again.
		write.complete(0, io.ErrClosedPipe)
		wake(io.EOF)
		c.syncEvents()
		if !c.disconnected || c.userReadCallback != nil || calls != want {
			t.Fatalf("disconnect before event %t, callbacks %d, want %d", before, calls, want)
		}
	}
}

func TestSocketBIOCloseDuringFatalAlert(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	if err := b.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	raw := &fatalAlertSocket{Conn: a, started: make(chan struct{})}
	client := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache())
	conn := client.CreateSSLClientSocket(&base.HostStream{Conn: raw}, base.HostPortPair{Host: "proxy.example", Port: 443}, client.testSocketConfig(false))
	done := conn.startConnect(context.Background())
	if _, err := b.Read(make([]byte, defaultOpenSSLBufferSize)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte{23, 3, 3, 0, 0}); err != nil {
		t.Fatal(err)
	}
	waitSocketEvent(t, raw.started)
	conn.closeForTest()
	if conn.alertPending || len(done) != 0 || !errors.Is(conn.connectErr, bssl.SSL_R_UNEXPECTED_RECORD) {
		t.Fatal("Disconnect lost the alert or delivered a canceled callback")
	}
}

func TestSocketBIOTimedOutFatalAlert(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	if err := b.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	client := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache())
	conn := client.CreateSSLClientSocket(&base.HostStream{Conn: a}, base.HostPortPair{Host: "proxy.example", Port: 443}, client.testSocketConfig(false))
	done := conn.startConnect(context.Background())
	if _, err := b.Read(make([]byte, defaultOpenSSLBufferSize)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte{23, 3, 3, 0, 0}); err != nil {
		t.Fatal(err)
	}
	// Leave all but the first byte of the fatal alert blocked in Write.
	var prefix [1]byte
	if _, err := io.ReadFull(b, prefix[:]); err != nil || prefix[0] != 21 {
		t.Fatalf("alert prefix %x, err %v", prefix, err)
	}
	if err := a.SetWriteDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := waitSocketEvent(t, done); !errors.Is(err, bssl.SSL_R_UNEXPECTED_RECORD) {
		t.Fatalf("lost handshake error %v", err)
	}
	conn.closeForTest()
}
