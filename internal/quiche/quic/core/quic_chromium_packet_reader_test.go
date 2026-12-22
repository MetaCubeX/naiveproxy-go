package core

import (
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
	r.resume = make(chan struct{}, count+1)
	r.completed = make(chan datagramRead, count)
	for i := 0; i < count; i++ {
		r.completed <- datagramRead{}
	}
	s.writer = &chromiumPacketWriter{forceWriteBlocked: true}
	s.taskRunner = runner
	s.alarms.initialize(&s.quicConnection, quicChromiumAlarmFactory{taskRunner: runner})
	s.io.active.Store(true)
	observed := make(chan int, 1)
	runner.Call(func() {
		runner.PostTask(func() { observed <- count - len(r.completed) })
		r.startReading()
	})
	if n := <-observed; n != yieldAfterPacketsRead {
		t.Fatalf("posted callback ran after %d datagrams", n)
	}
	runner.Call(func() {
		s.io.active.Store(false)
		s.alarms.cancelAllAlarms()
		if n := count - len(r.completed); n != count || r.numPacketsRead != 0 || !r.readPending {
			t.Errorf("after yield: reads=%d burst=%d", n, r.numPacketsRead)
		}
	})
}

func TestReaderYieldBudget(t *testing.T) {
	now := time.Unix(1, 0)
	r := chromiumPacketReader{visitor: new(Session), completed: make(chan datagramRead, 1), yieldAfter: now.Add(yieldAfterDuration)}
	r.visitor.setTestTime(r.yieldAfter)
	for i := 1; i <= 32; i++ {
		if r.shouldYield() {
			t.Fatal("yielded on exact boundary", i)
		}
	}
	if !r.shouldYield() || r.numPacketsRead != 0 {
		t.Fatal("33rd synchronous completion")
	}
	r.visitor.setTestTime(r.yieldAfter.Add(time.Nanosecond))
	if !r.shouldYield() {
		t.Fatal("duration boundary")
	}
	r.resume = make(chan struct{}, 3)
	r.numPacketsRead = yieldAfterPacketsRead
	r.startReading()
	if !r.readPending || r.numPacketsRead != 0 {
		t.Fatal("waiting for data must reset burst")
	}
	// A pending completion starts a fresh burst. If it inherited the
	// exhausted budget, it would yield before consuming the queued read.
	r.completed <- datagramRead{}
	r.visitor.setTestTime(now)
	r.onReadComplete(datagramRead{})
	if len(r.completed) != 0 || !r.readPending || len(r.resume) != 3 {
		t.Fatal("synchronous read after the callback did not start a new burst")
	}
}

type packetReadFixture struct {
	net.Conn
	reads      int
	lastPacket []byte
}

func (w *packetReadFixture) Read(dst []byte) (int, error) {
	w.reads++
	if w.lastPacket != nil {
		return copy(dst, w.lastPacket), io.EOF
	}
	dst[0] = byte(w.reads)
	return len(dst), base.ERR_MSG_TOO_BIG
}

func TestReaderBoundedReadAhead(t *testing.T) {
	udp := &packetReadFixture{}
	r := newChromiumPacketReader(udp, new(Session))
	r.read()
	const count = 75
	for i := 1; i <= count; i++ {
		d := <-r.completed
		if d.n != 1473 || d.packet[0] != byte(i) {
			t.Fatal("read", i, d)
		}
		if !r.processReadResult(d) {
			t.Fatal("truncation stopped the reader")
		}
		if i < count {
			r.read()
		}
	}
	r.stopReading()
	if udp.reads != count+yieldAfterPacketsRead-1 {
		t.Fatal("unexpected read-ahead", udp.reads-count)
	}
	if _, ok := r.readIfReady(); ok {
		t.Fatal("completion after shutdown")
	}
}

func TestReaderResult(t *testing.T) {
	s := activeTestSession(t)
	r := chromiumPacketReader{visitor: s}
	s.reader = &r
	now := time.Now()
	for _, d := range []datagramRead{{}, {err: base.ERR_MSG_TOO_BIG}, {n: 1474}, {n: 1473, err: &net.OpError{Op: "read", Err: syscall.EMSGSIZE}}} {
		r.processReadResult(d)
		if s.err != nil {
			t.Fatal("empty or oversized datagram", s.err)
		}
	}
	if runtime.GOOS == "windows" && !r.processReadResult(datagramRead{err: syscall.Errno(10040)}) {
		t.Fatal("WSAEMSGSIZE")
	}
	p := peerPacket(t, s, 1, pingFrame{}.quicFrame(), paddingFrame{numPaddingBytes: 2}.quicFrame())
	d := datagramRead{packet: new(readBuffer)}
	d.n = copy(d.packet[:], p)
	r.visitor.setTestTime(now)
	r.processReadResult(d)
	if s.err != nil || s.idleNetworkDetector.timeOfLastReceivedPacket != now {
		t.Fatal("visitor dispatch", s.err)
	}
	s.writer = newChromiumPacketWriter(nil)
	r.processReadResult(datagramRead{err: io.ErrUnexpectedEOF})
	if s.writer.finalWrite || !errors.Is(s.err, io.ErrUnexpectedEOF) {
		t.Fatal("non-truncation error", s.err)
	}
}

func TestChromiumReadErrorOnLastDatagram(t *testing.T) {
	s := activeTestSession(t)
	s.writer = newChromiumPacketWriter(nil)
	udp := &packetReadFixture{lastPacket: peerPacket(t, s, 3, pingFrame{}.quicFrame(), paddingFrame{numPaddingBytes: 2}.quicFrame())}
	r := newChromiumPacketReader(udp, s)
	s.reader = r
	now := s.stats.start.Add(time.Second)
	r.resume = make(chan struct{}, 2)
	r.completed = make(chan datagramRead, 1)
	r.startReading()
	r.startReading()
	if !r.readPending || len(r.resume) != 1 {
		t.Fatal("scheduled over a pending read")
	}
	go r.readPackets()
	defer r.stopReading()
	d := <-r.completed
	if d.err != nil || d.n != len(udp.lastPacket) {
		t.Fatal("final packet was not delivered separately", d.n, d.err)
	}
	r.visitor.setTestTime(now)
	r.onReadComplete(d)
	if r.readPending {
		r.onReadComplete(<-r.completed)
	}
	if r.readPending || udp.reads != 1 {
		t.Fatal("read continued after the terminal error")
	}
	var e *ConnectionError
	if s.idleNetworkDetector.timeOfLastReceivedPacket != now || !errors.As(s.err, &e) || e.Reason != "net::ERR_CONNECTION_CLOSED" || !errors.Is(e, io.EOF) || s.writer.finalWrite {
		t.Fatal("final packet or error not delivered", s.err)
	}
}

func TestSessionDispatchWriteBeforeRead(t *testing.T) {
	for _, failed := range []bool{false, true} {
		s := activeTestSession(t)
		s.reader = &chromiumPacketReader{visitor: s, readPending: true}
		s.writer = &chromiumPacketWriter{delegate: s, pending: make(chan []byte, 2), packet: []byte("pending")}
		s.migration = &clientMigration{sendPacketAfterMigration: true}
		s.writer.completed = make(chan datagramWrite, 1)
		s.reader.completed = make(chan datagramRead, 1)
		s.migration.packetReaders = []*pathValidationContext{{reader: s.reader, writer: s.writer}}
		if failed {
			s.writer.completed <- datagramWrite{err: io.ErrShortWrite}
		} else {
			s.writer.completed <- datagramWrite{n: len(s.writer.packet)}
		}
		s.reader.completed <- datagramRead{err: io.EOF}
		s.dispatchCompletions()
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
	initial := &chromiumPacketReader{visitor: s, readPending: true}
	current := &chromiumPacketReader{visitor: s, readPending: true, numPacketsRead: 1, resume: make(chan struct{}, 1)}
	s.reader = current
	s.writer = newChromiumPacketWriter(nil)
	initial.completed = make(chan datagramRead, 1)
	current.completed = make(chan datagramRead, 1)
	s.migration = &clientMigration{packetReaders: []*pathValidationContext{{reader: initial}, {reader: current}}}
	s.createStream(0)
	s.onStreamClosed(0)
	current.completed <- datagramRead{}
	s.dispatchCompletions()
	if len(s.closedStreams) != 1 || len(current.resume) != 1 || !initial.readPending || s.lastReceivedPacketInfo.reader != nil {
		t.Fatal("cleaned up a stream during the current socket's read burst")
	}
	// The original socket may still return a result via the select case.
	initial.completed <- datagramRead{err: io.EOF}
	s.dispatchCompletions()
	if s.err != nil || initial.readPending || !current.readPending || len(s.closedStreams) != 1 {
		t.Fatal("old socket changed the current socket's state", s.err)
	}
	s.closedStreamsCleanUpAlarm.fire()
	if len(s.closedStreams) != 0 {
		t.Fatal("cleanup alarm did not release the closed stream")
	}
	current.completed <- datagramRead{err: io.EOF}
	s.dispatchCompletions()
	if !errors.Is(s.err, io.EOF) || current.readPending || s.lastReceivedPacketInfo.reader != nil {
		t.Fatal("current socket error was lost after migration", s.err)
	}
}

func TestIgnoredDatagramDoesNotDispatchWrite(t *testing.T) {
	s := activeTestSession(t)
	s.writer.forceWriteBlocked = false
	now := s.stats.start
	ack := &s.uberReceivedPacketManager.receivedPacketManagers[applicationData]
	ack.recordPacketReceived(&packetHeader{packetNumber: 8}, now)
	ack.ackTimeout, s.alarms.deadlines[ackSlot] = now, now
	// The read callback runs before the already due alarm. An empty
	// datagram never reaches QuicConnection::ProcessUdpPacket.
	s.reader.resume = make(chan struct{}, 1)
	s.reader.completed = make(chan datagramRead, 1)
	s.reader.completed <- datagramRead{}
	s.io.active.Store(true)
	s.pumpIO()
	s.io.active.Store(false)
	if len(s.reader.completed) != 0 || len(s.writer.pending) != 0 || !s.ackAlarm().isSet() {
		t.Fatal("ignored datagram dispatched the ACK before its alarm")
	}
	s.setTestTime(now)
	s.alarms.fireAlarms()
	if len(s.writer.pending) != 1 || s.ackAlarm().isSet() {
		t.Fatal("ACK alarm did not resume writing")
	}
}

func TestSessionDispatchWriteRetry(t *testing.T) {
	s := activeTestSession(t)
	executor := chromium.NewSingleThreadTaskExecutor()
	w := &chromiumPacketWriter{delegate: s, runner: executor.TaskRunner(), pending: make(chan []byte, 2), packet: []byte("pending")}
	s.writer = w
	s.migration = &clientMigration{sendPacketAfterMigration: true}
	w.completed = make(chan datagramWrite, 1)
	w.completed <- datagramWrite{err: noBufferError()}
	s.dispatchCompletions()
	if !w.retryTimer.IsRunning() || !s.migration.sendPacketAfterMigration || len(w.pending) != 0 {
		t.Fatal("write unblocked while in backoff")
	}
	s.dispatchCompletions()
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
	s.finishStartProbing(c, nil)
	path := s.pathValidator.path
	select {
	case <-path.writer.completed:
	case <-time.After(time.Second):
		t.Fatal("missing probe")
	}
	s.writer = newChromiumPacketWriter(nil)
	path.writer.completed <- datagramWrite{err: io.ErrShortWrite}
	delegate := path.writer.delegate
	s.dispatchCompletions()
	if s.err != nil || s.pathValidator.path != nil || !c.closed || s.reader == path.reader {
		t.Fatal("probe failure affected the active socket", s.err)
	}
	// A validation timeout can also cancel a probe while the task that
	// carries its completion is waiting behind the alarm callback.
	next := &pathValidationContext{reader: new(chromiumPacketReader), writer: &chromiumPacketWriter{packet: []byte("next")}}
	s.pathValidator.path = next
	s.dispatchCompletions()
	delegate.onWriteError(io.ErrShortWrite)
	delegate.onWriteUnblocked()
	if s.pathValidator.path != next || !next.writer.isWriteBlocked() {
		t.Fatal("retired probe completed on its replacement")
	}
	s.pathValidator.resetPathValidation()
}
