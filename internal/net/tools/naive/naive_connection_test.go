package naive

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

// A transport whose reads and writes complete only when the test releases
// them. There is no local TCP socket or dependence on OS write coalescing.
type relayPeer struct {
	net.Conn
	reads             chan int
	receive           chan []byte
	writes            chan []byte
	release           chan struct{}
	fin, closed       chan struct{}
	once              sync.Once
	closeCount        atomic.Int32
	readErr, writeErr error
}

func (s *relayPeer) Read(b []byte) (int, error) {
	select {
	case s.reads <- len(b):
	case <-s.closed:
		return 0, net.ErrClosed
	}
	select {
	case data := <-s.receive:
		if data == nil {
			return 0, io.EOF
		}
		return copy(b, data), s.readErr
	case <-s.closed:
		return 0, net.ErrClosed
	}
}

func (s *relayPeer) Write(b []byte) (int, error) {
	select {
	case s.writes <- bytes.Clone(b):
	case <-s.closed:
		return 0, net.ErrClosed
	}
	select {
	case <-s.release:
		if s.writeErr != nil {
			return len(b) / 2, s.writeErr
		}
		return len(b), nil
	case <-s.closed:
		return 0, net.ErrClosed
	}
}

func (s *relayPeer) IsConnectedAndIdle() bool { return false }
func (s *relayPeer) CloseWrite() error        { close(s.fin); return nil }
func (s *relayPeer) Close() error {
	s.closeCount.Add(1)
	s.once.Do(func() { close(s.closed) })
	return nil
}

func TestOnBothDisconnected(t *testing.T) {
	for _, tc := range []struct{ client, server, want error }{
		{io.EOF, base.ERR_CONNECTION_CLOSED, nil},
		{base.ERR_FAILED, io.EOF, base.ERR_FAILED},
		{base.ERR_FAILED, base.ERR_CONNECTION_RESET, base.ERR_CONNECTION_RESET},
	} {
		c := new(connection)
		c.errors[clientSide], c.errors[serverSide] = tc.client, tc.server
		calls := 0
		c.runCallback = func(conn *connection, result error) {
			calls++
			if conn != c || c.runCallback != nil || result != tc.want {
				t.Errorf("client %v, server %v: result %v, want %v", tc.client, tc.server, result, tc.want)
			}
		}
		c.onBothDisconnected()
		c.onBothDisconnected()
		if calls != 1 {
			t.Errorf("completion count: %d", calls)
		}
	}
}

func runRelay(t *testing.T, typ paddingType, now func() time.Time) (*connection, *relayPeer) {
	t.Helper()
	peer := &relayPeer{reads: make(chan int, 1), receive: make(chan []byte, 1),
		writes: make(chan []byte, 1), release: make(chan struct{}, 1),
		fin: make(chan struct{}), closed: make(chan struct{})}
	p := NewProxy(NewConfig(), http.NetworkSessionContext{})
	t.Cleanup(p.Close)
	if now != nil {
		p.now = now
		p.nullTicks = time.Time{}
	}
	socket := &base.HostStream{Conn: peer, Runner: p.session.Runner}
	c := &connection{proxy: p,
		clientSocket: newClientSocket(), server: newPaddingSocket(socket, typ, serverSide)}
	c.serverSocketHandle.Socket = socket
	p.session.Runner.Call(func() {
		p.tunnels = []tunnel{{nak: c.nak}}
		p.connectionByID[c.id] = c
		p.doRun(c)
	})
	return c, peer
}

func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(2 * time.Second):
		t.Fatal("relay did not make progress")
		var zero T
		return zero
	}
}

func TestRelayPullPush(t *testing.T) {
	c, peer := runRelay(t, paddingVariant1, nil)
	if size := receive(t, peer.reads); size != maxBufferSize {
		t.Fatal(size)
	}
	put := func(b []byte) {
		t.Helper()
		if n, err := c.Write(b); err != nil || n != len(b) {
			t.Fatalf("Write = %d, %v", n, err)
		}
	}
	frame := func(want []byte) {
		t.Helper()
		data := receive(t, peer.writes)
		if len(data) < 3 || int(binary.BigEndian.Uint16(data)) != len(want) ||
			len(data) != len(want)+3+int(data[2]) || !bytes.Equal(data[3:3+len(want)], want) {
			t.Fatalf("got %d wire bytes, want a frame of %d", len(data), len(want))
		}
	}
	put([]byte("start"))
	frame([]byte("start"))
	a := bytes.Repeat([]byte{'a'}, 100)
	b := bytes.Repeat([]byte{'b'}, 100)
	want := append(bytes.Clone(a), b...)
	put(a)
	put(b)
	a[0], b[0] = 'X', 'Y'
	peer.release <- struct{}{}
	frame(want)
	done := make(chan error, 1)
	go func() { done <- c.CloseWrite() }()
	select {
	case <-peer.fin:
		t.Fatal("early FIN")
	default:
	}
	peer.release <- struct{}{}
	if err := receive(t, done); err != nil {
		t.Fatal(err)
	}
	receive(t, peer.fin)
	if _, err := c.Write([]byte("after FIN")); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	peer.receive <- []byte{0, 2, 1, 'o', 'k', 0}
	var reply [2]byte
	if n, err := io.ReadFull(c, reply[:]); err != nil || n != 2 || string(reply[:]) != "ok" {
		t.Fatal(n, err, reply)
	}
	peer.receive <- nil
	if n, err := c.Read(reply[:]); n != 0 || err != io.EOF {
		t.Fatal(n, err)
	}
	receive(t, peer.closed)
}

func TestRelayReadBudgetAndDeadline(t *testing.T) {
	var elapsed atomic.Int64
	start := time.Unix(1700000000, 0)
	now := func() time.Time { return start.Add(chromium.Nanoseconds(elapsed.Load())) }
	c, peer := runRelay(t, paddingNone, now)
	if size := receive(t, peer.reads); size != maxBufferSize {
		t.Fatal(size)
	}
	var buf [1]byte
	if err := c.SetReadDeadline(time.Now().Add(2 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if n, err := c.Read(buf[:]); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(n, err)
	}
	_ = c.SetReadDeadline(time.Time{})
	elapsed.Store(int64(time.Second))
	peer.receive <- []byte("ab")
	if _, err := c.Read(buf[:]); buf[0] != 'a' || err != nil {
		t.Fatal(buf, err)
	}
	stamp := now()
	lastWrite := func() (w time.Time) {
		c.proxy.session.Runner.Call(func() { w = c.getLastWriteTime() })
		return
	}
	if !lastWrite().Equal(stamp) {
		t.Fatal(lastWrite())
	}
	elapsed.Add(int64(10 * time.Second))
	if _, err := c.Read(buf[:]); buf[0] != 'b' || err != nil {
		t.Fatal(buf, err)
	}
	if size := receive(t, peer.reads); size != maxBufferSize {
		t.Fatal(size)
	}
	if !lastWrite().Equal(stamp) {
		t.Fatal("application read changed Push timestamp")
	}
	elapsed.Store(int64(stamp.Add(c.proxy.idleTimeout).Sub(start)))
	c.proxy.session.Runner.Call(c.proxy.cleanUpIdleConnections)
	select {
	case <-peer.closed:
		t.Fatal("idle expired at equality")
	default:
	}
	elapsed.Add(int64(time.Microsecond))
	c.proxy.session.Runner.Call(c.proxy.cleanUpIdleConnections)
	receive(t, peer.closed)
}

func TestRelayLastReadWithError(t *testing.T) {
	for _, terminal := range []error{io.EOF, io.ErrUnexpectedEOF} {
		var elapsed atomic.Int64
		c, peer := runRelay(t, paddingNone, func() time.Time { return time.Unix(elapsed.Load(), 0) })
		receive(t, peer.reads)
		elapsed.Store(1)
		peer.readErr = terminal
		peer.receive <- []byte("last")
		var b [4]byte
		if n, err := io.ReadFull(c, b[:]); n != 4 || err != nil || string(b[:]) != "last" {
			t.Fatal(n, err, b)
		}
		receive(t, peer.closed)
		if n, err := c.Read(b[:]); n != 0 || err != terminal {
			t.Fatal(n, err)
		}
		select {
		case <-peer.reads:
			t.Fatal("retried a terminal read")
		default:
		}
	}
}

func TestRelayEOFBeforeFINCompletion(t *testing.T) {
	c := (&relayEndpoint{}).connection(time.Now)
	c.finPending = true
	c.onServerRead(0, io.EOF)
	if !c.isConnected(serverSide) || !c.isConnected(clientSide) || c.finSent {
		t.Fatal("EOF disconnected a pending CloseWrite")
	}
	c.onFinishWrite(0, nil)
	if !c.finSent || c.finErr != nil || c.isConnected(serverSide) || c.isConnected(clientSide) {
		t.Fatal("FIN completion did not deliver the pending EOF")
	}
	if n, err := c.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatal(n, err)
	}
}

func TestRelayWriteBackpressure(t *testing.T) {
	c, peer := runRelay(t, paddingNone, nil)
	_, _ = c.Write([]byte("blocked"))
	receive(t, peer.writes)
	full := bytes.Repeat([]byte{17}, maxBufferSize)
	if n, err := c.Write(full); n != len(full) || err != nil {
		t.Fatal(n, err)
	}
	_ = c.SetWriteDeadline(time.Now().Add(2 * time.Millisecond))
	if n, err := c.Write([]byte{1}); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(n, err)
	}
	_ = c.SetWriteDeadline(time.Time{})
	peer.release <- struct{}{}
	if data := receive(t, peer.writes); !bytes.Equal(data, full) {
		t.Fatal("queue changed")
	}
	if n, err := c.Write([]byte{2}); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte{3}); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	peer.release <- struct{}{}
	if data := receive(t, peer.writes); !bytes.Equal(data, []byte{2}) {
		t.Fatal(data)
	}
	peer.release <- struct{}{}
	receive(t, peer.closed)
}

func TestRelayCloseWithPendingWrites(t *testing.T) {
	c, peer := runRelay(t, paddingNone, nil)
	_, _ = c.Write([]byte{1})
	receive(t, peer.writes)
	_, _ = c.Write(make([]byte, maxBufferSize))
	done := make(chan error, 3)
	go func() { _, err := c.Write([]byte{2}); done <- err }()
	go func() { _, err := c.Read(make([]byte, 1)); done <- err }()
	go func() { done <- c.CloseWrite() }()
	_ = c.Close()
	for i := 0; i < 3; i++ {
		if err := receive(t, done); !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	}
	c.proxy.Close()
	receive(t, peer.closed)
}

func TestRelayPullErrorWithPendingPush(t *testing.T) {
	c, peer := runRelay(t, paddingNone, nil)
	receive(t, peer.reads)
	peer.receive <- []byte("reply")
	var first [1]byte
	if _, err := io.ReadFull(c, first[:]); err != nil || first[0] != 'r' {
		t.Fatal(first, err)
	}
	// Exercise OnPullError while the peer's last Push is still owned by
	// the application. Only the source can be disconnected immediately.
	c.proxy.session.Runner.Call(func() {
		c.onPullError(serverSide, clientSide, io.EOF)
		if c.proxy.findConnection(c.id) != c {
			t.Error("run completed before the pending write")
		}
	})
	receive(t, peer.closed)
	if err := c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if rest, err := io.ReadAll(c); err != nil || string(rest) != "eply" {
		t.Fatalf("remaining response %q, %v", rest, err)
	}
	c.proxy.session.Runner.Call(func() {
		if c.proxy.findConnection(c.id) != nil {
			t.Error("run did not complete after the final write")
		}
	})
}

func TestRelayPullErrorDuringUpload(t *testing.T) {
	c, peer := runRelay(t, paddingNone, nil)
	if _, err := c.Write([]byte("body")); err != nil {
		t.Fatal(err)
	}
	receive(t, peer.writes)
	c.proxy.session.Runner.Call(func() {
		c.onPullError(clientSide, serverSide, net.ErrClosed)
		if c.isConnected(clientSide) || !c.isConnected(serverSide) || !c.writePending[serverSide] {
			t.Error("upload lost its pending write")
		}
	})
	peer.release <- struct{}{}
	receive(t, peer.closed)
	c.proxy.session.Runner.Call(func() {
		if c.proxy.findConnection(c.id) != nil || c.writePending[serverSide] {
			t.Error("upload did not finish on successful write completion")
		}
	})
}

// relayEndpoint counts writes above the padding layer, at the same
// boundary as Endpoint::Write in the reference driver.
type relayEndpoint struct {
	net.Conn
	write            func([]byte) (int, error)
	pushes, accepted int
}

func (e *relayEndpoint) Write(b []byte) (int, error) {
	e.pushes++
	n, err := e.write(b)
	if n > 0 && n <= len(b) {
		e.accepted += n
	}
	return n, err
}
func (e *relayEndpoint) IsConnectedAndIdle() bool { return false }
func (e *relayEndpoint) Close() error             { return nil }

func (e *relayEndpoint) connection(now func() time.Time) *connection {
	p := &Proxy{now: now}
	c := newConnection(0, p, base.NetworkAnonymizationKey{})
	c.serverSocketHandle.Socket = &base.HostStream{Conn: e}
	c.server = inlinePaddingSocket(e, paddingNone, serverSide)
	return c
}

func push(write func([]byte) (int, error), data []byte) (int, error) {
	e := &relayEndpoint{write: write}
	c := e.connection(time.Now)
	defer c.Close()
	c.readBuffers[clientSide] = relayBuffers.Get().(*relayBuffer)
	copy(c.readBuffers[clientSide][:], data)
	c.onPullComplete(clientSide, serverSide, len(data), nil)
	return e.accepted, c.errors[serverSide]
}

func TestRelayShortWriteCompletion(t *testing.T) {
	for _, last := range []int{-1, 0, 1, 4} {
		calls := 0
		e := &relayEndpoint{write: func(p []byte) (int, error) {
			calls++
			if calls == 1 {
				return 2, nil
			}
			if calls != 2 || string(p) != "cde" {
				t.Errorf("write %d: %q", calls, p)
				return 0, io.ErrUnexpectedEOF
			}
			if last == 1 {
				return last, io.ErrClosedPipe
			}
			return last, nil
		}}
		runner := testutil.NewTaskRunner()
		t.Cleanup(runner.Close)
		c := newConnection(0, &Proxy{now: time.Now}, base.NetworkAnonymizationKey{})
		transport := &base.HostStream{Conn: e, Runner: runner}
		c.serverSocketHandle.Socket = transport
		c.server = newPaddingSocket(transport, paddingNone, serverSide)
		done := make(chan error, 1)
		runner.Call(func() {
			c.runCallback = func(_ *connection, err error) { done <- err }
			c.readBuffers[clientSide] = relayBuffers.Get().(*relayBuffer)
			c.onPullComplete(clientSide, serverSide, copy(c.readBuffers[clientSide][:], "abcde"), nil)
		})
		err := receive(t, done)
		accepted := e.accepted
		if last == 1 {
			if accepted != 3 || err != io.ErrClosedPipe {
				t.Fatal(accepted, err)
			}
		} else if accepted != 2 || err != io.ErrShortWrite {
			t.Fatal(accepted, err)
		}
	}
}

func TestRelayDrainsResponseAfterUploadStops(t *testing.T) {
	c, peer := runRelay(t, paddingNone, nil)
	receive(t, peer.reads)
	if _, err := c.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	receive(t, peer.writes)
	if _, err := c.Write([]byte("queued")); err != nil {
		t.Fatal(err)
	}
	peer.receive <- []byte("reply")
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != 'r' {
		t.Fatal(b, err)
	}
	// The write callback runs before the application consumes the rest.
	peer.writeErr = errors.Join(base.ERR_CONNECTION_CLOSED, http.ErrResponseComplete)
	peer.release <- struct{}{}
	done := make(chan error, 1)
	go func() { done <- c.CloseWrite() }()
	if err := receive(t, done); !errors.Is(err, base.ERR_CONNECTION_CLOSED) {
		t.Fatal(err)
	}
	peer.receive <- nil
	if rest, err := io.ReadAll(c); err != nil || string(rest) != "eply" {
		t.Fatalf("remaining response %q, %v", rest, err)
	}
	receive(t, peer.closed)
}

func TestRelayPaddingWriteErrorClosesTransportOnce(t *testing.T) {
	c, peer := runRelay(t, paddingVariant1, nil)
	receive(t, peer.reads)
	if _, err := c.Write([]byte("payload")); err != nil {
		t.Fatal(err)
	}
	receive(t, peer.writes)
	peer.writeErr = io.ErrUnexpectedEOF
	peer.release <- struct{}{}
	receive(t, peer.closed)
	c.proxy.session.Runner.Call(func() {})
	if n, err := c.Read(make([]byte, 1)); n != 0 || err != peer.writeErr {
		t.Fatalf("Read after partial padding write = %d, %v", n, err)
	}
	if n := peer.closeCount.Load(); n != 1 {
		t.Fatalf("transport closed %d times", n)
	}
}

func TestRelayYieldAfterTick(t *testing.T) {
	start := time.Unix(1700000000, 0)
	var elapsed int64
	clock := func() time.Time { return start.Add(chromium.Nanoseconds(elapsed)) }
	endpoint := &relayEndpoint{write: func(p []byte) (int, error) { return len(p), nil }}
	c := endpoint.connection(clock)
	defer c.Close()
	c.yieldAfterTime[clientSide] = start.Add(http.YieldAfterDuration)
	for i, ns := range []int64{0, 1, 999, 1000} {
		elapsed = int64(http.YieldAfterDuration) + ns
		c.readBuffers[clientSide] = relayBuffers.Get().(*relayBuffer)
		c.readBuffers[clientSide][0] = 'x'
		c.push(clientSide, serverSide, 1)
		if endpoint.accepted != i+1 || c.errors[serverSide] != nil {
			t.Fatal(endpoint.accepted, c.errors[serverSide])
		}
		if got := c.bytesPassedWithoutYielding[clientSide]; int(got) != (i+1)%4 {
			t.Fatalf("at deadline + %d ns, budget %d", ns, got)
		}
	}
}
