package core

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

type postedTaskRecorder struct {
	ClientApplication
	runs int
}

func (app *postedTaskRecorder) RunPostedTasks() { app.runs++ }

func TestPostedTasksAtReaderYield(t *testing.T) {
	app := new(postedTaskRecorder)
	s := &Session{application: app, wake: make(chan struct{}, 1)}
	deadline := time.Now().Add(time.Hour)
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	r := &chromiumPacketReader{completed: make(chan datagramRead, 1), yieldAfter: deadline}
	w := new(chromiumPacketWriter)
	read := func() sessionCompletions {
		t.Helper()
		return s.waitForCompletions(context.Background(), timer, deadline, false, r, w, nil)
	}
	// The first synchronous completions stay in StartReading. The 33rd
	// schedules its own OnReadComplete behind the existing tasks.
	for i := 0; i < yieldAfterPacketsRead; i++ {
		r.completed <- datagramRead{n: i + 1}
		if result := read(); !result.readReady || result.incoming.n != i+1 || app.runs != 0 {
			t.Fatalf("read %d completed %+v, task runs %d", i+1, result, app.runs)
		}
	}
	r.completed <- datagramRead{n: 33}
	if result := read(); !result.readReady || app.runs != 1 {
		t.Fatalf("yielded %+v, task runs %d", result, app.runs)
	}
	s.signal()
	if result := read(); result.readReady || app.runs != 2 {
		t.Fatalf("pending read %+v, task runs %d", result, app.runs)
	}
}

func TestReaderYieldBudget(t *testing.T) {
	now := time.Unix(1, 0)
	r := chromiumPacketReader{completed: make(chan datagramRead, 1), yieldAfter: now.Add(yieldAfterDuration)}
	for i := 1; i <= 32; i++ {
		if r.shouldYield(r.yieldAfter) {
			t.Fatal("yielded on exact boundary", i)
		}
	}
	if !r.shouldYield(r.yieldAfter) || r.numPacketsRead != 0 {
		t.Fatal("33rd synchronous completion")
	}
	if !r.shouldYield(r.yieldAfter.Add(time.Nanosecond)) {
		t.Fatal("duration boundary")
	}
	r.completed <- datagramRead{n: 1}
	if d, got := r.readIfReady(now); !got || d.n != 1 || r.numPacketsRead != 1 {
		t.Fatal("missing completed read")
	}
	if _, got := r.readIfReady(now); got || r.numPacketsRead != 0 {
		t.Fatal("waiting for data must reset burst")
	}
}

type packetReadFixture struct {
	net.Conn
	reads int
}

func (w *packetReadFixture) Read(dst []byte) (int, error) {
	w.reads++
	dst[0] = byte(w.reads)
	return len(dst), nil
}

func TestReaderOneOutstandingBuffer(t *testing.T) {
	udp := &packetReadFixture{}
	r := newChromiumPacketReader(udp)
	r.startReadLoop(nil)
	for i := 1; i <= 75; i++ {
		d := <-r.completed
		if d.n != 1473 || d.err != nil || r.buffer[0] != byte(i) {
			t.Fatal("read", i, d)
		}
		// The read worker has handed off the only receive buffer. This
		// access is synchronized with the next Read by startReading.
		if udp.reads != i {
			t.Fatal("socket read ahead of visitor")
		}
		r.processReadResult(nil, datagramRead{}, time.Now())
		if i < 75 {
			r.startReading(time.Now())
		}
	}
	r.stopReading()
	if _, ok := <-r.completed; ok {
		t.Fatal("extra read on shutdown")
	}
}

func TestReaderResult(t *testing.T) {
	s := activeTestSession(t)
	var r chromiumPacketReader
	s.reader = &r
	now := time.Now()
	for _, d := range []datagramRead{{}, {err: base.ERR_MSG_TOO_BIG}, {n: 1474}, {n: 1473, err: &net.OpError{Op: "read", Err: syscall.EMSGSIZE}}} {
		r.processReadResult(s, d, now)
		if s.err != nil {
			t.Fatal("empty or oversized datagram", s.err)
		}
	}
	if runtime.GOOS == "windows" && !r.processReadResult(s, datagramRead{err: syscall.Errno(10040)}, now) {
		t.Fatal("WSAEMSGSIZE")
	}
	p := peerPacket(t, s, 1, quicFrame{typ: fPing}, quicFrame{typ: fPadding, value: 2})
	copy(r.buffer[:], p)
	r.processReadResult(s, datagramRead{n: len(p)}, now)
	if s.err != nil || s.idleNetworkDetector.timeOfLastReceivedPacket != now {
		t.Fatal("visitor dispatch", s.err)
	}
	r.processReadResult(s, datagramRead{err: io.ErrUnexpectedEOF}, now)
	if !s.silent || !errors.Is(s.err, io.ErrUnexpectedEOF) {
		t.Fatal("non-truncation error", s.err)
	}
}

func TestChromiumReadErrorOnLastDatagram(t *testing.T) {
	s := activeTestSession(t)
	r := chromiumPacketReader{resume: make(chan struct{}, 2)}
	s.reader = &r
	now := s.start.Add(time.Second)
	r.startReading(now)
	r.startReading(now)
	if !r.readPending || len(r.resume) != 1 {
		t.Fatal("scheduled over a pending read")
	}
	p := peerPacket(t, s, 3, quicFrame{typ: fPing}, quicFrame{typ: fPadding, value: 2})
	copy(r.buffer[:], p)
	if r.processReadResult(s, datagramRead{n: len(p), err: io.EOF}, now) || r.readPending {
		t.Fatal("read continued after the terminal error")
	}
	var e *ConnectionError
	if s.idleNetworkDetector.timeOfLastReceivedPacket != now || !errors.As(s.err, &e) || e.Reason != "net::ERR_CONNECTION_CLOSED" || !errors.Is(e, io.EOF) || !s.silent {
		t.Fatal("final packet or error not delivered", s.err)
	}
}

func TestSessionDispatchWriteBeforeRead(t *testing.T) {
	for _, failed := range []bool{false, true} {
		s := activeTestSession(t)
		s.reader = &chromiumPacketReader{readPending: true}
		s.writer = &chromiumPacketWriter{pending: make(chan []byte, 2), packet: []byte("pending")}
		s.migration = &clientMigration{sendPacketAfterMigration: true}
		completed := sessionCompletions{
			writeReady: true, written: datagramWrite{n: len(s.writer.packet)},
			readReady: true, incoming: datagramRead{err: io.EOF},
		}
		if failed {
			completed.written = datagramWrite{err: io.ErrShortWrite}
		}
		s.dispatchCompletions(context.Background(), s.reader, &completed)
		if s.reader.readPending || s.migration.receiving != nil {
			t.Fatal("read completion did not release the reader")
		}
		if failed {
			if !errors.Is(s.err, io.ErrShortWrite) || len(s.writer.pending) != 0 {
				t.Fatal("read error displaced the failed write", s.err)
			}
			continue
		}
		if !errors.Is(s.err, io.EOF) || s.migration.sendPacketAfterMigration || len(s.writer.pending) != 1 {
			t.Fatal("first migrated write did not precede the terminal read", s.err)
		}
		_, frames := readApplicationFrames(t, s, <-s.writer.pending)
		if len(frames) > 0 && frames[0].typ == fPadding {
			frames = frames[1:]
		}
		if len(frames) != 1 || frames[0].typ != fPing {
			t.Fatalf("first migrated packet contained %+v", frames)
		}
	}
}

func TestSessionDispatchReaderAfterMigration(t *testing.T) {
	s := activeTestSession(t)
	initial := &chromiumPacketReader{readPending: true}
	current := &chromiumPacketReader{readPending: true, numPacketsRead: 1, resume: make(chan struct{}, 1)}
	s.reader = current
	s.migration = &clientMigration{}
	s.prepareStreamForDestruction(s.createStream(0))
	ctx := context.Background()
	s.dispatchCompletions(ctx, initial, &sessionCompletions{readReady: true, packetReader: current})
	if len(s.closedStreams) != 1 || len(current.resume) != 1 || !initial.readPending || s.migration.receiving != nil {
		t.Fatal("cleaned up a stream during the current socket's read burst")
	}
	// The original socket may still return a result via the select case.
	result := sessionCompletions{readReady: true, incoming: datagramRead{err: io.EOF}}
	s.dispatchCompletions(ctx, initial, &result)
	if s.err != nil || initial.readPending || !current.readPending || len(s.closedStreams) != 0 {
		t.Fatal("old socket changed the current socket's state", s.err)
	}
	result.packetReader = current
	s.dispatchCompletions(ctx, initial, &result)
	if !errors.Is(s.err, io.EOF) || current.readPending || s.migration.receiving != nil {
		t.Fatal("current socket error was lost after migration", s.err)
	}
}

func TestSessionDispatchWriteRetry(t *testing.T) {
	s := activeTestSession(t)
	w := &chromiumPacketWriter{pending: make(chan []byte, 2), packet: []byte("pending")}
	s.writer = w
	s.migration = &clientMigration{sendPacketAfterMigration: true}
	completed := sessionCompletions{writeReady: true, written: datagramWrite{err: noBufferError()}}
	s.dispatchCompletions(context.Background(), nil, &completed)
	if w.retryAt.IsZero() || !s.migration.sendPacketAfterMigration || len(w.pending) != 0 {
		t.Fatal("write unblocked while in backoff")
	}
	s.resumePacketWrites(w.retryAt.Add(-time.Nanosecond), true)
	if len(w.pending) != 0 {
		t.Fatal("retried before the deadline")
	}
	s.resumePacketWrites(w.retryAt, false)
	if len(w.pending) != 1 || string(<-w.pending) != "pending" || !w.retryAt.IsZero() {
		t.Fatal("missing original datagram at retry deadline")
	}
}

func TestSessionDispatchProbeWriteError(t *testing.T) {
	s, c := pathTestSession(t, true)
	s.finishStartProbing(c, s.start)
	path := s.migration.validator.path
	select {
	case <-path.writer.completed:
	case <-time.After(time.Second):
		t.Fatal("missing probe")
	}
	s.dispatchCompletions(context.Background(), s.reader, &sessionCompletions{
		probeWriteReady: true, probeWritten: datagramWrite{err: io.ErrShortWrite},
	})
	if s.err != nil || s.migration.validator.path != nil || !c.closed || s.reader == path.reader {
		t.Fatal("probe failure affected the active socket", s.err)
	}
}
