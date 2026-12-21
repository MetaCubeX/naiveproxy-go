package core

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
)

type writeHookConn struct {
	net.Conn
	write func([]byte) (int, error)
}

func (c writeHookConn) Write(packet []byte) (int, error) { return c.write(packet) }

func TestBlockedPacketWriterYieldsToTimer(t *testing.T) {
	s := activeTestSession(t)
	runner := newRunningSessionPool(t).Runner
	s.alarms = newAlarmMultiplexer(&s.quicConnection, quicChromiumAlarmFactory{taskRunner: runner}, s.onAlarm)
	// Neither end of the pipe supplies data or drains the writer.
	pipe := s.reader.socket
	defer pipe.Close()
	entered := make(chan struct{})
	s.reader.socket = writeHookConn{Conn: pipe, write: func(p []byte) (int, error) {
		close(entered)
		return pipe.Write(p)
	}}
	if err := s.createStream(0).WriteOrBufferData(make([]byte, 8<<10), true); err != nil {
		t.Fatal(err)
	}
	runner.PostTask(func() {
		ctx, cancel := context.WithCancel(context.Background())
		s.cancel = cancel
		s.startIO(&sessionIO{ctx: ctx, runner: runner})
	})
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("no write to the pipe")
	}
	runner.PostDelayedTask(func() {
		if !s.writer.isWriteBlocked() || s.writer.batch == nil || s.writer.batch.count < 2 {
			t.Error("expected a pending multi-packet write")
		}
		s.RequestClose(0, "timer")
	}, time.Millisecond)
	select {
	case <-s.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("blocked I/O prevented timer or shutdown")
	}
}

func TestPacketWriterBatchRetry(t *testing.T) {
	var attempts []byte
	wire := writeHookConn{write: func(p []byte) (int, error) {
		attempts = append(attempts, p...)
		switch len(attempts) {
		case 2, 3, 5:
			return 0, base.ERR_NO_BUFFER_SPACE
		}
		return len(p), nil
	}}
	w := newChromiumPacketWriter(wire, nil, func() {})
	defer w.onSocketClosed()
	for i := byte(1); i <= 4; i++ {
		w.buffer[0] = i
		if w.submitPacket(w.buffer[:1], i < 4) != (i < 4) {
			t.Fatal("unexpected continuation", i)
		}
	}
	for i, want := range []int32{1, 2, 1, 0} {
		if err := w.onWriteComplete(<-w.completed); err != nil || w.retryCount != want {
			t.Fatalf("completion %d: retry count %d, error %v", i, w.retryCount, err)
		}
		if want != 0 {
			if !w.isWriteBlocked() || w.packet[0] != attempts[len(attempts)-1] {
				t.Fatal("lost failed datagram", attempts)
			}
			w.retryPacketAfterNoBuffers()
		}
	}
	if !bytes.Equal(attempts, []byte{1, 2, 2, 2, 3, 3, 4}) || w.isWriteBlocked() || w.batch != nil {
		t.Fatal("incorrect datagram sequence", attempts)
	}
}

func TestPacketWriterBatchStopsOnShortWrite(t *testing.T) {
	var attempts []byte
	wire := writeHookConn{write: func(p []byte) (int, error) {
		attempts = append(attempts, p...)
		if len(attempts) == 2 {
			return 0, nil
		}
		return len(p), nil
	}}
	w := newChromiumPacketWriter(wire, nil, func() {})
	defer w.onSocketClosed()
	for i := 0; i < maxPacketsPerBatch; i++ {
		if w.submitPacket([]byte{byte(i)}, true) != (i+1 < maxPacketsPerBatch) {
			t.Fatal("unexpected batch boundary", i)
		}
	}
	if err := w.onWriteComplete(<-w.completed); err != io.ErrShortWrite || !bytes.Equal(attempts, []byte{0, 1}) {
		t.Fatal("wrote past a permanent error", attempts, err)
	}
	// Pacing can prevent the next packet after a continuation. An empty
	// result must still submit the preceding datagram without delay.
	if !w.submitPacket([]byte{42}, true) || w.submitPacket(nil, false) {
		t.Fatal("incomplete write did not flush")
	}
	if err := w.onWriteComplete(<-w.completed); err != nil || !bytes.Equal(attempts, []byte{0, 1, 42}) {
		t.Fatal("incorrect tail", attempts, err)
	}
}

func noBufferError() error {
	code := syscall.ENOBUFS
	if runtime.GOOS == "windows" {
		code = syscall.Errno(10055)
	}
	return &net.OpError{Op: "write", Net: "udp", Err: os.NewSyscallError("sendto", code)}
}

func TestPacketWriterNoBuffers(t *testing.T) {
	writer := chromiumPacketWriter{runner: chromium.NewSingleThreadTaskExecutor().TaskRunner()}
	packet := []byte("datagram")
	start := time.Unix(100, 0)
	now := start
	for i := 0; i < 12; i++ {
		if !writer.maybeRetryAfterWriteError(noBufferError(), packet) {
			t.Fatalf("failed to buffer retry %d", i)
		}
		if !writer.isWriteBlocked() || !bytes.Equal(writer.packet, packet) || !writer.retryTimer.IsRunning() || writer.retryTimer.GetCurrentDelay() != time.Millisecond<<i {
			t.Fatalf("invalid retry %d: %+v", i, writer)
		}
		now = now.Add(writer.retryTimer.GetCurrentDelay())
	}
	if now.Sub(start) != 4095*time.Millisecond {
		t.Fatal("incorrect retry budget", now.Sub(start))
	}
	// Drive the final unsuccessful retry through OnWriteComplete.
	wire := writeHookConn{write: func([]byte) (int, error) { return 0, noBufferError() }}
	if err := writer.writePacketToSocket(wire, writer.packet); base.MapSystemError(err) != base.ERR_NO_BUFFER_SPACE || writer.isWriteBlocked() {
		t.Fatal("retry limit not enforced", err)
	}
	if err := writer.writePacketToSocket(wire, packet); err != nil || writer.retryCount != 1 {
		t.Fatal("did not buffer first error", err)
	}
	wire.write = func(p []byte) (int, error) { return len(p), nil }
	if err := writer.writePacketToSocket(wire, writer.packet); err != nil || writer.isWriteBlocked() || writer.retryCount != 0 || writer.retryTimer.IsRunning() {
		t.Fatal("did not clear retry state", err)
	}
	for _, tc := range []struct {
		n         int
		err, want error
	}{
		{0, syscall.EMSGSIZE, syscall.EMSGSIZE},
		{0, net.ErrClosed, net.ErrClosed},
		{1, syscall.ENOBUFS, syscall.ENOBUFS},
		{1, nil, io.ErrShortWrite},
	} {
		wire.write = func([]byte) (int, error) { return tc.n, tc.err }
		if err := writer.writePacketToSocket(wire, packet); !errors.Is(err, tc.want) || writer.isWriteBlocked() {
			t.Fatalf("n=%d err=%v: %v", tc.n, tc.err, err)
		}
	}
}

func TestPacketWriterAlarms(t *testing.T) {
	s := activeTestSession(t)
	now := s.stats.start
	retry := now.Add(100 * time.Millisecond)
	s.alarms.deadlines[sendSlot] = now
	s.uberReceivedPacketManager.receivedPacketManagers[applicationData].ackTimeout = now
	if got := s.nextAlarm(retry); got != retry {
		t.Fatal("write-only alarm during backoff", got)
	}
	s.alarms.deadlines[retransmissionSlot] = now.Add(50 * time.Millisecond)
	if got := s.nextAlarm(retry); got != s.alarms.deadlines[retransmissionSlot] {
		t.Fatal("PTO masked during backoff", got)
	}
	if got := s.nextAlarm(time.Time{}); got != now {
		t.Fatal("overdue ACK not released after backoff", got)
	}
}

// Exercise the real dial loop, including the read pump and cancellation,
// without requiring an external QUIC server. No packet is accepted by the
// socket, and packet number 1 must remain in its serialization buffer.
func TestPacketWriterDialBackoff(t *testing.T) {
	for _, op := range []string{"cancel", "read error", "write error"} {
		t.Run(op, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			var first []byte
			writes := 0
			var previous time.Time
			wire := writeHookConn{Conn: a, write: func(packet []byte) (int, error) {
				now := time.Now()
				if first == nil {
					first = bytes.Clone(packet)
				} else if !bytes.Equal(first, packet) {
					return 0, errors.New("replaced pending packet")
				} else if now.Sub(previous) < time.Millisecond<<(writes-1) {
					return 0, errors.New("premature retransmission")
				}
				previous = now
				writes++
				if writes == 4 {
					switch op {
					case "cancel":
						cancel()
					case "read error":
						b.Close()
					case "write error":
						return 0, syscall.EMSGSIZE
					}
				}
				return 0, noBufferError()
			}}
			cfg := ssl.NewClientContext(ssl.NewNaiveConfigService(), nil).NewQUICCryptoConfig(map[string]struct{}{"proxy.example": {}}).ForServer("proxy.example", 443)
			_, err := dialTestClient(t, ctx, wire, cfg)
			switch op {
			case "watchdog":
				if !errors.Is(err, net.ErrClosed) {
					t.Fatal(err)
				}
			case "cancel":
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			case "read error":
				if !errors.Is(err, io.EOF) {
					t.Fatal(err)
				}
			case "write error":
				if !errors.Is(err, syscall.EMSGSIZE) {
					t.Fatal(err)
				}
			}
		})
	}
}

// End a local session just as the buffered packet is retried. A fresh
// CONNECTION_CLOSE must not overwrite the packet or restart the retry timer.
func TestPacketWriterClose(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	cfg := ssl.NewClientContext(ssl.NewNaiveConfigService(), nil).NewQUICCryptoConfig(map[string]struct{}{"proxy.example": {}}).ForServer("proxy.example", 443)
	entered := make(chan struct{})
	proceed := make(chan struct{})
	writes := 0
	wire := writeHookConn{Conn: a, write: func([]byte) (int, error) {
		writes++
		if writes == 2 {
			close(entered)
			<-proceed
		}
		return 0, noBufferError()
	}}
	s, err := newSession(wire, newRunningSessionPool(t), testProxyKey(443), false, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.startCryptoConnect(ctx)
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		close(proceed)
		t.Fatal("missing scheduled write")
	}
	s.onTestSequence(func() { s.fail(newConnectionCloseFrame(qNoError, 0, "local shutdown", 0), false) })
	close(proceed)
	select {
	case <-s.Done():
	case <-time.After(time.Second):
		t.Fatal("backoff delayed shutdown")
	}
	if writes != 2 {
		t.Fatalf("unexpected write after shutdown: %d writes", writes)
	}
}

func TestMigrationWriteUnblocked(t *testing.T) {
	for _, mode := range []string{"idle", "ack", "stream"} {
		t.Run(mode, func(t *testing.T) {
			s := activeTestSession(t)
			w := &chromiumPacketWriter{pending: make(chan []byte, 1), completed: make(chan datagramWrite, 1)}
			s.writer = w
			s.migration = &clientMigration{sendPacketAfterMigration: true}
			// A PATH_RESPONSE can still own the newly promoted writer. Its
			// completion must reach OnWriteUnblocked outside frame parsing.
			w.packet = []byte("pending")
			w.completed <- datagramWrite{n: len(w.packet)}
			s.takeWriteCompletion()
			if !w.isWriteBlocked() || len(w.completed) != 1 {
				t.Fatal("nested callback consumed the migration write")
			}
			if err := w.onWriteComplete(<-w.completed); err != nil {
				t.Fatal(err)
			}
			now := s.stats.start.Add(time.Millisecond)
			want := uint64(fPing)
			switch mode {
			case "ack":
				ack := &s.uberReceivedPacketManager.receivedPacketManagers[applicationData]
				ack.recordPacketReceived(&packetHeader{packetNumber: 8}, now)
				ack.ackTimeout, s.alarms.deadlines[ackSlot] = now, now
				want = fAck
			case "stream":
				if err := s.createStream(0).WriteOrBufferData([]byte("pending"), false); err != nil {
					t.Fatal(err)
				}
				want = fStream
			}
			s.onWriteUnblocked(now)
			if s.err != nil || s.migration.sendPacketAfterMigration || len(w.pending) != 1 {
				t.Fatal("missing first write on migrated path", s.err)
			}
			_, frames := readApplicationFrames(t, s, <-w.pending)
			if len(frames) > 0 && frames[0].typ == fPadding {
				frames = frames[1:]
			}
			if len(frames) != 1 || frames[0].typ != want {
				t.Fatalf("first write got %+v, want frame %d", frames, want)
			}
			if err := w.onWriteComplete(datagramWrite{n: len(w.packet)}); err != nil {
				t.Fatal(err)
			}
			s.onWriteUnblocked(now)
			if s.err != nil || len(w.pending) != 0 {
				t.Fatal("sent an extra packet after unblocking", s.err)
			}
		})
	}
}

func TestClosingPacketsStopOnBackpressure(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	writes := 0
	wire := writeHookConn{Conn: a, write: func([]byte) (int, error) {
		writes++
		return 0, noBufferError()
	}}
	writer := &chromiumPacketWriter{}
	writer.writeClosingPackets(wire, [][]byte{{1}, {2}})
	if writes != 1 || !writer.isWriteBlocked() || !bytes.Equal(writer.packet, []byte{1}) {
		t.Fatalf("submitted another close datagram after ENOBUFS: writes=%d packet=%x", writes, writer.packet)
	}
}

func TestQUICInteropNoBufferSpace(t *testing.T) {
	p := echoServer(t)
	// Interrupt the first Initial and then a 1-RTT datagram. Verify that
	// the UDP peer receives exactly the bytes from the original attempt.
	var arm atomic.Bool
	remaining := 3
	var buffered []byte
	recovered := 0
	s := p.dial(t, func(c net.Conn) net.Conn {
		return writeHookConn{Conn: c, write: func(packet []byte) (int, error) {
			if arm.Swap(false) {
				remaining = 2
			}
			if buffered != nil && !bytes.Equal(buffered, packet) {
				return 0, errors.New("packet changed during ENOBUFS retry")
			}
			if remaining > 0 {
				if buffered == nil {
					buffered = bytes.Clone(packet)
				}
				remaining--
				return 0, noBufferError()
			}
			if buffered != nil {
				recovered++
				buffered = nil
			}
			return c.Write(packet)
		}}
	})
	p.echo(t, s, []byte("first"))
	arm.Store(true)
	p.echo(t, s, bytes.Repeat([]byte("busy"), 16384))
	p.echo(t, s, []byte("still usable"))
	s.Close()
	if recovered != 2 {
		t.Fatalf("recovered %d datagrams", recovered)
	}
}

// A blocking transport must not postpone processing reads, idle alarms
// or context cancellation until its current Write completes.
func TestPacketWriterPendingCompletion(t *testing.T) {
	for _, cause := range []string{"read", "timeout", "cancel", "watchdog"} {
		t.Run(cause, func(t *testing.T) {
			a, b := net.Pipe()
			defer b.Close()
			counted := &countedDatagramConn{Conn: a}
			wire := &stallWriter{Conn: counted, stall: make(chan struct{}), entered: make(chan struct{}), unblock: make(chan struct{})}
			defer a.Close()
			close(wire.stall)
			cfg := ssl.NewClientContext(ssl.NewNaiveConfigService(), nil).NewQUICCryptoConfig(map[string]struct{}{"proxy.example": {}}).ForServer("proxy.example", 443)
			s, err := newSession(wire, newRunningSessionPool(t), testProxyKey(443), false, cfg)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s.startCryptoConnect(ctx)
			select {
			case <-wire.entered:
			case <-time.After(2 * time.Second):
				t.Fatal("Initial never reached the socket")
			}
			switch cause {
			case "read":
				b.Close()
			case "timeout":
				s.onTestSequence(func() {
					s.setNetworkTimeouts(s.config().maxTimeBeforeCryptoHandshake, 10*time.Millisecond)
					s.signal()
				})
			case "cancel":
				cancel()
			case "watchdog":
				// Force the watchdog to win while the event loop cannot yet
				// tear down the connection. Its Close releases the blocked Write.
				s.onTestSequence(func() {
					s.fail(net.ErrClosed, true)
					s.closeWatchdog.Reset(0)
				})
				select {
				case <-wire.unblock:
				case <-time.After(time.Second):
					t.Fatal("watchdog did not unblock the socket")
				}
			}
			select {
			case <-s.Done():
			case <-time.After(time.Second):
				t.Fatal("pending write blocked the event loop")
			}
			if got := counted.closes.Load(); got != 1 {
				t.Errorf("socket closed %d times", got)
			}
			err = s.Err()
			switch cause {
			case "read":
				if !errors.Is(err, io.EOF) {
					t.Fatal(err)
				}
			case "timeout":
				var e *ConnectionError
				if !errors.As(err, &e) || e.internal != qNetworkIdleTimeout {
					t.Fatal(err)
				}
			case "watchdog":
				if !errors.Is(err, net.ErrClosed) {
					t.Fatal(err)
				}
			case "cancel":
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestChromiumWriteErrorClosePolicy(t *testing.T) {
	for _, tc := range []struct {
		err    error
		silent bool
	}{
		{syscall.EMSGSIZE, false},
		{base.ERR_MSG_TOO_BIG, false},
		{net.ErrClosed, true},
		{io.ErrShortWrite, true},
		{base.ERR_CONNECTION_RESET, true},
	} {
		s := activeTestSession(t)
		s.onWriteError(tc.err)
		var ce *ConnectionError
		if !errors.As(s.err, &ce) || !errors.Is(ce, tc.err) || ce.InternalCode() != uint32(qPacketWriteError) || s.silent != tc.silent || !s.writeErrorOccurred {
			t.Fatalf("%v became %v, silent %v", tc.err, s.err, s.silent)
		}
		s.onWriteError(io.ErrUnexpectedEOF)
		if s.err != ce || s.silent != tc.silent {
			t.Fatal("second error replaced the first")
		}
	}
	writer := chromiumPacketWriter{runner: chromium.NewSingleThreadTaskExecutor().TaskRunner()}
	if !writer.maybeRetryAfterWriteError(base.ERR_NO_BUFFER_SPACE, []byte{1}) || !writer.isWriteBlocked() {
		t.Fatal("pre-mapped error did not retry")
	}
}

func TestChromiumWriteErrorMuslCloseReason(t *testing.T) {
	for _, tc := range []struct {
		err    error
		reason string
		silent bool
	}{
		{syscall.EMSGSIZE, "Write failed with error: -142 (No error information)", false},
		{base.ERR_MSG_TOO_BIG, "Write failed with error: -142 (No error information)", false},
		{base.ERR_CONNECTION_RESET, "Write failed with error: -101 (No error information)", true},
		{net.ErrClosed, "Write failed with error: -3 (No error information)", true},
	} {
		s := activeTestSession(t)
		s.uberReceivedPacketManager.receivedPacketManagers[applicationData].recordPacketReceived(&packetHeader{packetNumber: 17}, s.stats.start)
		s.onWriteError(tc.err)
		var ce *ConnectionError
		if !errors.As(s.err, &ce) || !errors.Is(ce, tc.err) || ce.Reason != tc.reason || s.silent != tc.silent {
			t.Errorf("%v mapped to %v, silent=%t", tc.err, s.err, s.silent)
			continue
		}
		if s.silent {
			continue
		}
		packets := s.sendConnectionClosePacket(ce, make([]byte, maxOutgoingPacketSize), s.stats.start)
		if len(packets) != 1 {
			t.Fatal("close datagrams", len(packets))
		}
		_, frames := readApplicationFrames(t, s, packets[0])
		if len(frames) != 1 || frames[0].typ != fConnectionClose || frames[0].close.internal != qPacketWriteError ||
			frames[0].close.Code != 1 || frames[0].close.Reason != tc.reason {
			t.Fatal("wrong reason or unexpected ACK in writer failure close", frames)
		}
	}
}
