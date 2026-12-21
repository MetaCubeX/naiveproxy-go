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

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

func TestPostedTasksAtReaderYield(t *testing.T) {
	runner := testutil.NewTaskRunner()
	defer runner.Close()
	s := activeTestSession(t)
	// Empty datagrams cause the visitor to issue another read immediately.
	// Preload one more than the synchronous burst permits.
	const count = yieldAfterPacketsRead + 1
	r := s.reader
	r.resume = make(chan struct{}, count)
	r.completed = make(chan datagramRead, count)
	r.yieldAfter = time.Now().Add(time.Hour)
	for i := 0; i < count; i++ {
		r.completed <- datagramRead{}
	}
	s.writer = &chromiumPacketWriter{forceWriteBlocked: true}
	events := &sessionIO{ctx: context.Background(), runner: runner}
	s.alarms = newAlarmMultiplexer(&s.quicConnection, quicChromiumAlarmFactory{taskRunner: runner}, s.onAlarm)
	s.events.Store(events)
	observed := make(chan int, 1)
	runner.Call(func() {
		s.signal()
		runner.PostTask(func() { observed <- len(r.resume) })
	})
	if n := <-observed; n != yieldAfterPacketsRead {
		t.Fatalf("posted callback ran after %d datagrams", n)
	}
	runner.Call(func() {
		s.events.Store(nil)
		s.alarms.cancelAllAlarms()
		if n := len(r.resume); n != count || r.numPacketsRead != 0 {
			t.Errorf("after yield: reads=%d burst=%d", n, r.numPacketsRead)
		}
	})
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

	// An asynchronous completion calls OnReadComplete directly. The next
	// StartReading gets a fresh budget even after a short wait.
	r.completed <- datagramRead{}
	d, got := r.readIfReady(now.Add(time.Microsecond))
	if !got || r.numPacketsRead != 0 {
		t.Fatal("asynchronous read counted against the next burst")
	}
	r.resume = make(chan struct{}, 1)
	r.onReadComplete(new(Session), d, now)
	r.completed <- datagramRead{}
	if _, ok := r.readIfReady(r.yieldAfter); !ok || r.numPacketsRead != 1 {
		t.Fatal("synchronous read after the callback did not start a new burst")
	}
}

type packetReadFixture struct {
	net.Conn
	reads int
}

func (w *packetReadFixture) Read(dst []byte) (int, error) {
	w.reads++
	dst[0] = byte(w.reads)
	return len(dst), base.ERR_MSG_TOO_BIG
}

func TestReaderBoundedReadAhead(t *testing.T) {
	udp := &packetReadFixture{}
	r := newChromiumPacketReader(udp)
	r.startReadLoop(nil)
	const count = 75
	for i := 1; i <= count; i++ {
		d := <-r.completed
		if d.n != 1473 || d.packet[0] != byte(i) {
			t.Fatal("read", i, d)
		}
		if !r.processReadResult(nil, d, time.Now()) {
			t.Fatal("truncation stopped the reader")
		}
		if i < count {
			r.startReading(time.Now())
		}
	}
	r.stopReading()
	if udp.reads != count+yieldAfterPacketsRead-1 {
		t.Fatal("unexpected read-ahead", udp.reads-count)
	}
	if _, ok := r.readIfReady(time.Now()); ok {
		t.Fatal("completion after shutdown")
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
	p := peerPacket(t, s, 1, quicFrame{typ: framePing}, quicFrame{typ: framePadding, value: 2})
	d := datagramRead{packet: new(readBuffer)}
	d.n = copy(d.packet[:], p)
	r.processReadResult(s, d, now)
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
	now := s.stats.start.Add(time.Second)
	r.startReading(now)
	r.startReading(now)
	if !r.readPending || len(r.resume) != 1 {
		t.Fatal("scheduled over a pending read")
	}
	p := peerPacket(t, s, 3, quicFrame{typ: framePing}, quicFrame{typ: framePadding, value: 2})
	d := datagramRead{packet: new(readBuffer), err: io.EOF}
	d.n = copy(d.packet[:], p)
	if r.processReadResult(s, d, now) || r.readPending {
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
		s.writer = &chromiumPacketWriter{delegate: s, pending: make(chan []byte, 2), packet: []byte("pending")}
		s.migration = &clientMigration{sendPacketAfterMigration: true}
		completed := sessionCompletions{
			packetWriter: s.writer, written: datagramWrite{n: len(s.writer.packet)},
			packetReader: s.reader, incoming: datagramRead{err: io.EOF},
		}
		if failed {
			completed.written = datagramWrite{err: io.ErrShortWrite}
		}
		s.dispatchCompletions(&completed)
		if s.reader.readPending || s.lastReceivedPacketInfo.reader != nil {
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
		if len(frames) > 0 && frames[0].typ == framePadding {
			frames = frames[1:]
		}
		if len(frames) != 1 || frames[0].typ != framePing {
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
	s.createStream(0)
	s.onStreamClosed(0)
	s.dispatchCompletions(&sessionCompletions{packetReader: current})
	if len(s.closedStreams) != 1 || len(current.resume) != 1 || !initial.readPending || s.lastReceivedPacketInfo.reader != nil {
		t.Fatal("cleaned up a stream during the current socket's read burst")
	}
	// The original socket may still return a result via the select case.
	result := sessionCompletions{packetReader: initial, incoming: datagramRead{err: io.EOF}}
	s.dispatchCompletions(&result)
	if s.err != nil || initial.readPending || !current.readPending || len(s.closedStreams) != 1 {
		t.Fatal("old socket changed the current socket's state", s.err)
	}
	s.closedStreamsCleanUpAlarm.fire()
	if len(s.closedStreams) != 0 {
		t.Fatal("cleanup alarm did not release the closed stream")
	}
	result.packetReader = current
	s.dispatchCompletions(&result)
	if !errors.Is(s.err, io.EOF) || current.readPending || s.lastReceivedPacketInfo.reader != nil {
		t.Fatal("current socket error was lost after migration", s.err)
	}
}

func TestSessionDispatchWriteRetry(t *testing.T) {
	s := activeTestSession(t)
	executor := chromium.NewSingleThreadTaskExecutor()
	w := &chromiumPacketWriter{delegate: s, runner: executor.TaskRunner(), pending: make(chan []byte, 2), packet: []byte("pending")}
	s.writer = w
	s.migration = &clientMigration{sendPacketAfterMigration: true}
	completed := sessionCompletions{packetWriter: s.writer, written: datagramWrite{err: noBufferError()}}
	s.dispatchCompletions(&completed)
	if !w.retryTimer.IsRunning() || !s.migration.sendPacketAfterMigration || len(w.pending) != 0 {
		t.Fatal("write unblocked while in backoff")
	}
	s.resumePacketWrites(time.Now().Add(time.Second), false)
	if len(w.pending) != 0 {
		t.Fatal("packet pump ran the retry outside its timer callback")
	}
	go executor.Run()
	defer w.runner.Close()
	select {
	case packet := <-w.pending:
		if string(packet) != "pending" || w.retryTimer.IsRunning() {
			t.Fatal("missing original datagram at retry deadline")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("writer did not retry")
	}
}

func TestSessionDispatchProbeWriteError(t *testing.T) {
	s, c := pathTestSession(t, true)
	s.finishStartProbing(c, nil, s.stats.start)
	path := s.pathValidator.path
	select {
	case <-path.writer.completed:
	case <-time.After(time.Second):
		t.Fatal("missing probe")
	}
	completed := sessionCompletions{
		probe: path, probeWritten: datagramWrite{err: io.ErrShortWrite},
	}
	delegate := path.writer.delegate
	s.dispatchCompletions(&completed)
	if s.err != nil || s.pathValidator.path != nil || !c.closed || s.reader == path.reader {
		t.Fatal("probe failure affected the active socket", s.err)
	}
	// A validation timeout can also cancel a probe while the task that
	// carries its completion is waiting behind the alarm callback.
	next := &pathValidationContext{writer: &chromiumPacketWriter{packet: []byte("next")}}
	s.pathValidator.path = next
	s.dispatchCompletions(&completed)
	delegate.onWriteError(io.ErrShortWrite)
	delegate.onWriteUnblocked(s.stats.start)
	if s.pathValidator.path != next || !next.writer.isWriteBlocked() {
		t.Fatal("retired probe completed on its replacement")
	}
	s.pathValidator.resetPathValidation()
}
