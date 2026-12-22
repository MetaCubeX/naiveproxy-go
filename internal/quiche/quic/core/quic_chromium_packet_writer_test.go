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
)

type writeHookConn struct {
	net.Conn
	write func([]byte) (int, error)
}

func (c writeHookConn) Write(packet []byte) (int, error) { return c.write(packet) }

func TestBlockedPacketWriterYieldsToTimer(t *testing.T) {
	s := activeTestSession(t)
	runner := newTestRunner(t)
	s.alarms.initialize(&s.quicConnection, quicChromiumAlarmFactory{taskRunner: runner})
	// Neither end of the pipe supplies data or drains the writer.
	pipe := s.reader.socket
	defer pipe.Close()
	entered := make(chan struct{})
	s.reader.socket = writeHookConn{Conn: pipe, write: func(p []byte) (int, error) {
		close(entered)
		return pipe.Write(p)
	}}
	s.createStream(0).WriteOrBufferData(make([]byte, 8<<10), true)
	if s.err != nil {
		t.Fatal(s.err)
	}
	runner.PostTask(func() {
		s.StartReading()
		s.taskRunner = runner
		s.startIO()
		s.writer.setForceWriteBlocked(false)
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

type testPacketWriterDelegate struct {
	err       error
	unblocked int
}

func (d *testPacketWriterDelegate) onWriteError(err error) { d.err = err }
func (d *testPacketWriterDelegate) onWriteUnblocked()      { d.unblocked++ }

func TestPacketWriterDetachedCompletion(t *testing.T) {
	w := newChromiumPacketWriter(chromium.NewSingleThreadTaskExecutor().TaskRunner())
	w.writePacket([]byte{1})
	w.writePacket([]byte{2})
	w.flush()
	<-w.pending
	// A retired writer has no delegate when the socket result arrives.
	w.onWriteComplete(datagramWrite{err: base.ERR_NO_BUFFER_SPACE, sent: 1})
	if w.isWriteBlocked() || w.batch != nil || w.retryTimer.IsRunning() {
		t.Fatal("detached writer retained a batch or scheduled a retry")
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
	w := newChromiumPacketWriter(nil)
	delegate := &testPacketWriterDelegate{}
	w.delegate = delegate
	go w.writePackets(wire, func() {})
	defer w.onSocketClosed()
	for i := byte(1); i < 4; i++ {
		w.writePacket([]byte{i})
	}
	w.writePacket([]byte{4})
	w.flush()
	for i, want := range []int32{1, 2, 1, 0} {
		w.onWriteComplete(<-w.completed)
		if delegate.err != nil || w.retryCount != want {
			t.Fatalf("completion %d: retry count %d, error %v", i, w.retryCount, delegate.err)
		}
		if want != 0 {
			if !w.isWriteBlocked() || w.packet[0] != attempts[len(attempts)-1] {
				t.Fatal("lost failed datagram", attempts)
			}
			w.retryPacketAfterNoBuffers()
		}
	}
	if !bytes.Equal(attempts, []byte{1, 2, 2, 2, 3, 3, 4}) || w.isWriteBlocked() || w.batch != nil || delegate.unblocked != 1 {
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
	w := newChromiumPacketWriter(nil)
	delegate := &testPacketWriterDelegate{}
	w.delegate = delegate
	go w.writePackets(wire, func() {})
	defer w.onSocketClosed()
	for i := 0; i < maxPacketsPerBatch; i++ {
		if !w.canBufferPacket(false) || w.canBufferPacket(true) != (i+1 < maxPacketsPerBatch) || w.writePacket([]byte{byte(i)}) != writeStatusOK {
			t.Fatal("unexpected batch boundary", i)
		}
	}
	if w.canBufferPacket(false) || w.canBufferPacket(true) || w.writePacket([]byte{0xff}) != writeStatusBlocked {
		t.Fatal("writer accepted another packet past the final slot")
	}
	if w.flush() != writeStatusBlockedDataBuffered || !w.isWriteBlocked() {
		t.Fatal("writer lost the batch before the asynchronous write")
	}
	if w.flush() != writeStatusBlocked {
		t.Fatal("a second flush submitted the same batch twice")
	}
	w.onWriteComplete(<-w.completed)
	if delegate.err != io.ErrShortWrite || delegate.unblocked != 0 || !bytes.Equal(attempts, []byte{0, 1}) {
		t.Fatal("wrote past a permanent error", attempts, delegate.err)
	}
	// Pacing can prevent the next packet after a continuation. An empty
	// result must still submit the preceding datagram without delay.
	delegate.err = nil
	w.writePacket([]byte{42})
	w.flush()
	w.onWriteComplete(<-w.completed)
	if delegate.err != nil || delegate.unblocked != 1 || !bytes.Equal(attempts, []byte{0, 1, 42}) {
		t.Fatal("incorrect tail", attempts, delegate.err)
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
	// Drive the retry results through OnWriteComplete as the socket pump does.
	wire := writeHookConn{write: func([]byte) (int, error) { return 0, noBufferError() }}
	delegate := &testPacketWriterDelegate{}
	writer.delegate = delegate
	complete := func() error {
		writer.retryTimer.Stop()
		writer.packet = packet
		delegate.err = nil
		writer.onWriteComplete(writePacketToSocketImpl(wire, packet))
		return delegate.err
	}
	if err := complete(); base.MapSystemError(err) != base.ERR_NO_BUFFER_SPACE || writer.isWriteBlocked() {
		t.Fatal("retry limit not enforced", err)
	}
	if err := complete(); err != nil || writer.retryCount != 1 {
		t.Fatal("did not buffer first error", err)
	}
	wire.write = func(p []byte) (int, error) { return len(p), nil }
	if err := complete(); err != nil || writer.isWriteBlocked() || writer.retryCount != 0 || writer.retryTimer.IsRunning() {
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
		if err := complete(); !errors.Is(err, tc.want) || writer.isWriteBlocked() {
			t.Fatalf("n=%d err=%v: %v", tc.n, tc.err, err)
		}
	}
}

func TestPacketWriterAlarms(t *testing.T) {
	s := activeTestSession(t)
	now := s.stats.start
	retry := now.Add(100 * time.Millisecond)
	s.writer = &chromiumPacketWriter{packet: []byte("retrying")}
	s.alarms.deadlines[sendSlot] = now
	s.alarms.deadlines[ackSlot] = now
	ack := &s.uberReceivedPacketManager.receivedPacketManagers[applicationData]
	ack.recordPacketReceived(&packetHeader{packetNumber: 42}, now)
	ack.ackTimeout = now
	if got := s.nextAlarm(retry); got != now {
		t.Fatal("write retry postponed transport alarms", got)
	}
	s.setTestTime(now)
	s.alarms.fireAlarms()
	if s.err != nil || ack.ackTimeout != now || s.ackAlarm().isSet() || s.sendAlarm().isSet() {
		t.Fatal("blocked write must retain the ACK without rearming the expired alarms", s.err)
	}
	if got := s.nextAlarm(retry); got != retry {
		t.Fatal("unexpected wake during backoff", got)
	}
	s.alarms.deadlines[retransmissionSlot] = now.Add(50 * time.Millisecond)
	if got := s.nextAlarm(retry); got != s.alarms.deadlines[retransmissionSlot] {
		t.Fatal("PTO masked during backoff", got)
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
			cfg := testClientConfig()
			_, err := dialTestClient(t, ctx, wire, testServerID(443), cfg)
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
	cfg := testClientConfig()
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
	s, err := newSession(wire, newTestRunner(t), testServerID(443), false, cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.StartReading()
	s.startCryptoConnect(ctx)
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		close(proceed)
		t.Fatal("missing scheduled write")
	}
	s.onTestSequence(func() { s.closeConnection(qNoError, "local shutdown", sendConnectionClosePacket) })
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
			now := s.stats.start
			want := framePing
			switch mode {
			case "ack":
				ack := &s.uberReceivedPacketManager.receivedPacketManagers[applicationData]
				ack.recordPacketReceived(&packetHeader{packetNumber: 8}, now)
				ack.ackTimeout, s.alarms.deadlines[ackSlot] = now, now
				want = frameAck
			case "stream":
				s.createStream(0).WriteOrBufferData([]byte("pending"), false)
				if s.err != nil {
					t.Fatal(s.err)
				}
				want = frameStream
			}
			if !w.isWriteBlocked() || len(w.completed) != 1 || len(w.pending) != 0 {
				t.Fatal("nested callback consumed the migration write")
			}
			w.delegate = s
			w.onWriteComplete(<-w.completed)
			if s.err != nil || s.migration.sendPacketAfterMigration || len(w.pending) != 1 {
				t.Fatal("missing first write on migrated path", s.err)
			}
			_, frames := readApplicationFrames(t, s, <-w.pending)
			if len(frames) > 0 && frames[0].typ == framePadding {
				frames = frames[1:]
			}
			if len(frames) != 1 || frames[0].typ != want {
				t.Fatalf("first write got %+v, want frame %d", frames, want)
			}
			w.onWriteComplete(datagramWrite{n: len(w.packet)})
			if s.err != nil || len(w.pending) != 0 {
				t.Fatal("sent an extra packet after unblocking", s.err)
			}
		})
	}
}

func TestPacketWriterBlockedClosingBatch(t *testing.T) {
	s := activeTestSession(t)
	runner := newTestRunner(t)
	wire := &stallWriter{Conn: s.reader.socket, stall: make(chan struct{}), entered: make(chan struct{}), unblock: make(chan struct{})}
	close(wire.stall)
	s.reader.socket = wire
	s.taskRunner = runner
	s.writer.forceWriteBlocked = false

	var watchdog *time.Timer
	runner.Call(func() {
		s.StartReading()
		s.startIO()
		s.RequestClose(0, "local shutdown")
		watchdog = s.closeWatchdog
		watchdog.Reset(3 * time.Second)
	})
	select {
	case <-wire.entered:
	case <-time.After(time.Second):
		t.Fatal("closing packet never reached the socket")
	}
	// The writer ignores SetWriteDeadline. The sequence must still run
	// another task while the socket worker waits for the watchdog.
	resumed := make(chan struct{})
	runner.PostTask(func() {
		if s.io.active.Load() {
			t.Error("transport still attached during blocking shutdown")
		}
		close(resumed)
	})
	select {
	case <-resumed:
	case <-wire.unblock:
		t.Fatal("socket closed before the final write completed")
	case <-time.After(time.Second):
		t.Fatal("blocked closing write stalled the sequence")
	}
	watchdog.Reset(0)
	select {
	case <-s.Done():
	case <-time.After(time.Second):
		t.Fatal("watchdog did not interrupt the closing write")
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
	s := activeTestSession(t)
	writer := newChromiumPacketWriter(nil)
	s.writer = writer
	go writer.writePackets(wire, func() {})
	writer.writePacket([]byte{1})
	s.closeConnection(qInternalError, "closing", sendConnectionClosePacket)
	writer.finishWrite(wire)
	writer.onSocketClosed()
	if writes != 1 {
		t.Fatalf("submitted another close datagram after ENOBUFS: writes=%d", writes)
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
			cfg := testClientConfig()
			s, err := newSession(wire, newTestRunner(t), testServerID(443), false, cfg)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s.StartReading()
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
					s.closeWithError(net.ErrClosed, silentClose)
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
		s.writer = newChromiumPacketWriter(nil)
		s.onWriteError(tc.err)
		var ce *ConnectionError
		if !errors.As(s.err, &ce) || !errors.Is(ce, tc.err) || ce.InternalCode() != uint32(qPacketWriteError) || s.writer.finalWrite == tc.silent || !s.writeErrorOccurred {
			t.Fatalf("%v became %v, silent %v", tc.err, s.err, !s.writer.finalWrite)
		}
		s.onWriteError(io.ErrUnexpectedEOF)
		if s.err != ce || s.writer.finalWrite == tc.silent {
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
		s.writer = newChromiumPacketWriter(nil)
		s.onWriteError(tc.err)
		var ce *ConnectionError
		if !errors.As(s.err, &ce) || !errors.Is(ce, tc.err) || ce.Reason != tc.reason || s.writer.finalWrite == tc.silent {
			t.Errorf("%v mapped to %v, silent=%t", tc.err, s.err, !s.writer.finalWrite)
			continue
		}
		if tc.silent {
			continue
		}
		packets := s.writer.finalPackets()
		if len(packets) != 1 {
			t.Fatal("close datagrams", len(packets))
		}
		_, frames := readApplicationFrames(t, s, packets[0])
		if len(frames) != 1 || frames[0].typ != frameConnectionClose || frames[0].connectionCloseFrame.internal != qPacketWriteError ||
			frames[0].connectionCloseFrame.Code != 1 || frames[0].connectionCloseFrame.Reason != tc.reason {
			t.Fatal("wrong reason or unexpected ACK in writer failure close", frames)
		}
	}
}

func TestWriteQueuedPacketsAtBatchBoundary(t *testing.T) {
	s := activeTestSession(t)
	w := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = w
	defer w.releaseBatch()
	for i := 0; i < maxPacketsPerBatch+2; i++ {
		s.bufferedPackets.PushBack([]byte{byte(i)})
	}
	for first := 0; first <= maxPacketsPerBatch; first += maxPacketsPerBatch {
		s.writeIfNotBlocked()
		want := min(maxPacketsPerBatch, maxPacketsPerBatch+2-first)
		if len(w.pending) != 1 || w.batch == nil || w.batch.count != want || s.bufferedPackets.Size() != maxPacketsPerBatch+2-first-want {
			t.Fatal("did not fill the write batch in FIFO order", first, s.bufferedPackets.Size())
		}
		<-w.pending
		for i := 0; i < want; i++ {
			if !bytes.Equal(w.batch.packet(i), []byte{byte(first + i)}) {
				t.Fatal("wrong ciphertext", first, i)
			}
		}
		w.onWriteComplete(datagramWrite{})
	}
}

func TestProbeFlushesEarlierPacketsOnce(t *testing.T) {
	s := activeTestSession(t)
	w := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = w
	defer w.releaseBatch()
	f := s.scopedPacketFlusher()
	if !s.sendControlFrame(pingFrame{}.quicFrame()) || len(w.pending) != 0 {
		t.Fatal("PING was not retained by the outer scope")
	}
	if !s.sendConnectivityProbingPacket(w) || len(w.pending) != 1 || w.batch == nil || w.batch.count != 2 {
		t.Fatal("the probe must flush the batch immediately", s.err)
	}
	<-w.pending
	f.flush()
	if len(w.pending) != 0 || s.hasQueuedPackets() {
		t.Fatal("the outer scope resubmitted the probe")
	}
	for i, typ := range []quicFrameType{framePing, framePathChallenge} {
		h, frames := readApplicationFrames(t, s, w.batch.packet(i))
		if len(frames) != 0 && frames[0].typ == framePadding {
			frames = frames[1:]
		}
		if h.packetNumber != uint64(i+1) || len(frames) == 0 || frames[0].typ != typ {
			t.Fatal("unexpected probe ordering", h, frames)
		}
	}
}
