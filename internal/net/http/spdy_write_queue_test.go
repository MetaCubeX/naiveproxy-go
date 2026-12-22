package http

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

// Wire tests step immediate work by hand. The PING tests use the
// real timer queue and cancel each check before advancing their clock.
type manualRunner struct {
	*chromium.SingleThreadTaskRunner
	tasks []func()
}

// Keep the pump stopped. Tests advance immediate and delayed tasks by hand.
func newManualRunner() *manualRunner {
	return &manualRunner{SingleThreadTaskRunner: chromium.NewSingleThreadTaskExecutor().TaskRunner()}
}

func (r *manualRunner) PostTask(f func()) bool {
	r.tasks = append(r.tasks, f)
	return true
}
func (s *spdySession) manual() *manualRunner { return s.runner.(*manualRunner) }
func (s *spdySession) runNextTask() {
	r := s.manual()
	f := r.tasks[0]
	r.tasks = r.tasks[1:]
	f()
}
func (s *spdySession) runPostedTasks() {
	for len(s.manual().tasks) > 0 {
		s.runNextTask()
	}
}

type synchronousFrameSocket struct {
	testutil.SSLClientSocket
	incoming []byte
}

// Make one batch of peer frames available. The next ReadIfReady suspends
// the pump until the test supplies another batch.
func (s *spdySession) readTestFrames(frames ...[]byte) {
	s.socket.(*synchronousFrameSocket).incoming = bytes.Join(frames, nil)
	s.pumpReadLoop(readStateDoRead, 0, nil)
}

func (c *synchronousFrameSocket) ReadIfReady(b []byte, _ func(int, error)) (int, error) {
	if len(c.incoming) == 0 {
		return 0, base.ERR_IO_PENDING
	}
	n := copy(b, c.incoming)
	c.incoming = c.incoming[n:]
	return n, nil
}

func (c *synchronousFrameSocket) WriteAsync(b []byte, _ func(int, error)) (int, error) {
	return c.Write(b)
}

type shortFrameConn struct {
	net.Conn
	failAt int
	sent   bytes.Buffer
}

func (c *shortFrameConn) Write(p []byte) (int, error) {
	n := len(p)
	if n > 3 {
		n = 3
	}
	if c.failAt >= 0 && c.sent.Len()+n > c.failAt {
		n = c.failAt - c.sent.Len()
		if n == 0 {
			return 0, io.ErrUnexpectedEOF
		}
	}
	return c.sent.Write(p[:n])
}

func (c *shortFrameConn) Close() error { return nil }

func writeTestSession(t *testing.T, conn net.Conn, window int) *spdySession {
	t.Helper()
	s := &spdySession{socket: &synchronousFrameSocket{SSLClientSocket: testutil.SSLClientSocket{Conn: conn}}, sessionSendWindowSize: window, activeStreams: make(map[uint32]*spdyStream), pingInFlight: true, timeFunc: time.Now}
	s.pool = poolForTestSession(s)
	s.runner = newManualRunner()
	s.bufferedSpdyFramer = spdy.NewBufferedFramer(1<<18, time.Now)
	s.bufferedSpdyFramer.SetVisitor(s)
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func queueTestData(s *spdySession, id uint32, window int, data []byte) *spdyStream {
	st := newSpdyStream(s, base.DefaultPriority, window, streamMaxRecvWindowSize)
	bindTestStream(st)
	st.streamID = id
	st.ioState = stateOpen
	s.activeStreams[id] = st
	st.SendData(data, moreDataToSend)
	return st
}

func TestDoWriteCompleteConsumesShortWritePrefix(t *testing.T) {
	data := []byte("frame payload")
	var framer wire.Framer
	frame := framer.SerializeData(wire.NewDataIR(1, data))
	const window = 100
	for failAt := -1; failAt <= len(frame); failAt++ {
		conn := &shortFrameConn{failAt: failAt}
		s := writeTestSession(t, conn, window)
		stream := queueTestData(s, 1, window, data)
		pending := stream.pendingSendData
		if err := s.doWriteLoop(writeStateDoWrite, 0, nil); err != base.ERR_IO_PENDING {
			t.Fatalf("failAt=%d: idle write loop returned %v", failAt, err)
		}
		if s.writeState != writeStateIdle || s.inFlightWrite != nil || s.inFlightWriteFrameSize != 0 || !s.writeQueue.isEmpty() {
			t.Fatalf("failAt=%d: incomplete write loop", failAt)
		}
		sent := failAt
		if failAt < 0 || failAt == len(frame) {
			sent = len(frame)
			if s.errorOnClose != nil {
				t.Fatalf("successful write closed connection: %v", s.errorOnClose)
			}
		} else if !errors.Is(s.errorOnClose, io.ErrUnexpectedEOF) {
			t.Fatalf("failAt=%d: transport error %v", failAt, s.errorOnClose)
		}
		if !bytes.Equal(conn.sent.Bytes(), frame[:sent]) {
			t.Fatalf("failAt=%d: wrote %x", failAt, conn.sent.Bytes())
		}
		used := sent - wire.DataFrameMinimumSize
		if used < 0 {
			used = 0
		}
		if s.sessionSendWindowSize != window-used || stream.sendWindowSize != window-used {
			t.Fatalf("failAt=%d: window %d/%d, want %d", failAt, s.sessionSendWindowSize, stream.sendWindowSize, window-used)
		}
		if (sent == len(frame)) != (pending.BytesConsumed() == len(data)) {
			t.Fatalf("failAt=%d: reported %d bytes at frame completion", failAt, pending.BytesConsumed())
		}
	}
}

func TestDoWriteCompleteDrainsByNetError(t *testing.T) {
	var f wire.Framer
	for _, tt := range []struct {
		err  base.NetError
		want []byte
	}{
		{base.ERR_HTTP2_PROTOCOL_ERROR, f.SerializeGoAway(wire.NewGoAwayIR(0, decoder.ProtocolError, "Write error"))},
		{base.ERR_CONNECTION_RESET, nil},
	} {
		conn := &shortFrameConn{failAt: -1}
		s := writeTestSession(t, conn, 100)
		queueTestData(s, 1, 100, []byte("payload"))
		pending, ok := s.writeQueue.dequeue()
		if !ok {
			t.Fatal("missing pending write")
		}
		s.inFlightWrite = pending.frameProducer.ProduceBuffer()
		s.inFlightWriteFrameType = pending.frameType
		s.inFlightWriteStream = pending.stream
		s.inFlightWriteFrameSize = s.inFlightWrite.GetRemainingSize()
		s.writeState = writeStateDoWriteComplete
		s.doWriteLoop(writeStateDoWriteComplete, 0, tt.err)
		if s.errorOnClose != tt.err || !bytes.Equal(conn.sent.Bytes(), tt.want) {
			t.Fatalf("%v: drain error %v, sent %x", tt.err, s.errorOnClose, conn.sent.Bytes())
		}
	}
}

func TestDiscardRestoresCreditBeforeReentrantEnqueue(t *testing.T) {
	s := writeTestSession(t, &shortFrameConn{}, 3)
	first := queueTestData(s, 1, 3, []byte("one"))
	second := queueTestData(s, 3, 3, []byte("two"))
	if !second.sendStalledByFlowControl {
		t.Fatal("second stream did not stall")
	}
	s.writeQueue.removePendingWritesForStream(first)
	if first.sendWindowSize != 3 || second.sendStalledByFlowControl || second.sendWindowSize != 0 || s.sessionSendWindowSize != 0 {
		t.Fatalf("stream windows %d/%d, session window %d, stalled=%t", first.sendWindowSize, second.sendWindowSize, s.sessionSendWindowSize, second.sendStalledByFlowControl)
	}
	w, ok := s.writeQueue.dequeue()
	if !ok || w.stream != second || w.frameType != decoder.Data || !s.writeQueue.isEmpty() {
		t.Fatalf("lost reentrant write: %v", w)
	}
	buffer := w.frameProducer.ProduceBuffer()
	if string(buffer.GetRemaining()[wire.DataFrameMinimumSize:]) != "two" {
		t.Fatal("wrong payload")
	}
	buffer.Discard()
}

func TestRemoveWritesForStreamsAfter(t *testing.T) {
	var q spdyWriteQueue
	var discarded []byte
	for _, stream := range []*spdyStream{{streamID: 0, priority: base.Low}, {streamID: 3, priority: base.Highest}, {streamID: 5, priority: base.Highest}, {streamID: 7, priority: base.Low}} {
		if stream.streamID == 0 {
			q.enqueue(stream.priority, decoder.Headers, &headersBufferProducer{stream: stream}, stream)
			continue
		}
		id := byte(stream.streamID)
		b := spdy.NewBufferFromFrame([]byte{id})
		b.AddConsumeCallback(func(size int, source spdy.ConsumeSource) {
			if size != 1 || source != spdy.Discard {
				t.Errorf("unexpected callback: %d/%d", size, source)
			}
			discarded = append(discarded, id)
			q.enqueue(base.Highest, decoder.Ping, spdy.NewSimpleBufferProducer(spdy.NewBufferFromFrame([]byte{id})), nil)
		})
		q.enqueue(stream.priority, decoder.Data, spdy.NewSimpleBufferProducer(b), stream)
	}
	q.removePendingWritesForStreamsAfter(3)
	if !bytes.Equal(discarded, []byte{5, 7}) || q.numQueuedCappedFrames != 2 {
		t.Fatalf("discarded %v, capped=%d", discarded, q.numQueuedCappedFrames)
	}
	if w, ok := q.dequeue(); !ok || w.stream == nil || w.stream.streamID != 3 {
		t.Fatalf("first retained stream: %v", w)
	}
	for _, id := range discarded {
		if w, ok := q.dequeue(); !ok || w.frameType != decoder.Ping || w.frameProducer.ProduceBuffer().GetRemaining()[0] != id {
			t.Fatalf("lost callback frame %d", id)
		}
	}
	if !q.isEmpty() || q.numQueuedCappedFrames != 0 {
		t.Fatal("queue not empty")
	}
}

func TestCappedWritesDeferSessionDrain(t *testing.T) {
	s := writeTestSession(t, &shortFrameConn{failAt: -1}, 100)
	for i := 0; i <= sessionMaxQueuedCappedFrames; i++ {
		s.enqueueSessionWrite(base.Highest, decoder.Ping, []byte{0})
	}
	count := s.writeQueue.numQueuedCappedFrames
	if count != sessionMaxQueuedCappedFrames+1 || s.availabilityState != available {
		t.Fatalf("capped before the strict limit at %d", count)
	}
	for i := 0; i < 3; i++ {
		s.enqueueSessionWrite(base.Highest, decoder.Settings, []byte{0})
	}
	if s.availabilityState != goingAway || s.pool.FindAvailableSession(s.spdySessionKey) != nil || s.writeQueue.numQueuedCappedFrames != count {
		t.Fatal("overflow failed to make session unavailable before deferred close")
	}
	s.runPostedTasks()
	if s.availabilityState != draining || !errors.Is(s.Err(), base.ERR_CONNECTION_CLOSED) {
		t.Fatal("session did not drain", s.Err())
	}
}

func TestInFlightStreamCancellation(t *testing.T) {
	s, server := pipeSession(t, nil)
	stream := openStream(t, s, server, 1)
	data := []byte("kept until the transport finishes")
	original := append([]byte(nil), data...)
	written := startWrite(stream, data)
	var header [decoder.FrameHeaderSize]byte
	if _, err := io.ReadFull(server, header[:]); err != nil {
		t.Fatal(err)
	}
	if err := stream.Close(); err != nil {
		t.Fatal(err)
	}
	expectWrite(t, written, 0, net.ErrClosed)
	var retained bool
	s.call(func() {
		retained = s.inFlightWrite != nil && s.inFlightWriteStream == nil && s.inFlightWrite.GetRemainingSize() == len(header)+len(original)
	})
	if !retained {
		t.Fatal("cancellation must detach the stream without discarding the frame")
	}
	for i := range data {
		data[i] = 0
	}
	if _, err := io.ReadFull(server, data); err != nil || !bytes.Equal(data, original) {
		t.Fatalf("pending bytes %q, %v", data, err)
	}
	checkPaddedReset(t, server, 1, decoder.Cancel)
	openStream(t, s, server, 3)
}

func TestGoingAwayDetachesPendingAndCreatedStreams(t *testing.T) {
	s := writeTestSession(t, &shortFrameConn{}, 100)
	s.createdStreams = make(map[*spdyStream]struct{})
	s.maxConcurrentStreams = 1
	first, second, cancelled := new(spdyStreamRequest), new(spdyStreamRequest), new(spdyStreamRequest)
	if first.startRequest(s, base.DefaultPriority) != nil || cancelled.startRequest(s, base.DefaultPriority) != base.ERR_IO_PENDING || second.startRequest(s, base.DefaultPriority) != base.ERR_IO_PENDING {
		t.Fatal("unexpected stream admission")
	}
	st := bindTestStream(first.ReleaseStream())
	ready, written := make(chan error, 1), make(chan error, 1)
	second.callback = func(err error) { ready <- err }
	st.waitForHeadersSent(written)
	cancelled.CancelRequest()

	if len(s.createdStreams) != 1 || s.pendingCreateStreamQueues[base.DefaultPriority].Size() != 1 || s.pendingCreateStreamQueues[base.DefaultPriority].Front() != second {
		t.Fatal("cancelling a queued stream changed the reserved slot")
	}
	var f wire.Framer
	s.readTestFrames(f.SerializeGoAway(wire.NewGoAwayIR(0, decoder.NoError, "")))
	if len(s.createdStreams) != 0 || s.getNextPendingStreamRequest() != nil || !s.writeQueue.isEmpty() || s.availabilityState != draining {
		t.Fatal("GOAWAY retained stream requests")
	}
	select {
	case rv := <-written:
		if rv != st.err || st.err != base.ERR_HTTP2_SERVER_REFUSED_STREAM || st.headersSent {
			t.Fatalf("unexpected stream result %v", st.err)
		}
	default:
		t.Fatal("created stream not woken")
	}
	select {
	case rv := <-ready:
		if rv != base.ERR_HTTP2_SERVER_REFUSED_STREAM || second.stream != nil || second.callback != nil {
			t.Fatalf("unexpected pending request result %v", rv)
		}
	default:
		t.Fatal("pending request not woken")
	}
}

func TestLastStreamActivatesBeforePostedRequest(t *testing.T) {
	s := writeTestSession(t, &shortFrameConn{failAt: -1}, 100)
	s.createdStreams = make(map[*spdyStream]struct{})
	s.streamHiWaterMark = lastStreamID
	s.maxConcurrentStreams = 1
	var first, next spdyStreamRequest
	if first.startRequest(s, base.DefaultPriority) != nil || next.startRequest(s, base.DefaultPriority) != base.ERR_IO_PENDING {
		t.Fatal("unexpected initial admission")
	}
	var result error
	next.callback = func(rv error) { result = rv }
	last := bindTestStream(first.ReleaseStream())
	last.waitForHeadersSent(nil)
	last.SendRequestHeaders(headerblock.New(connectRequest.Headers), moreDataToSend)
	// PumpWriteLoop is already posted when a new slot appears. It
	// exhausts the session's IDs before CompleteStreamRequest can run.
	s.handleSetting(decoder.MaxConcurrentStreams, 2)
	if len(s.manual().tasks) != 2 || next.session != s || !s.pendingCreateStreamQueues[base.DefaultPriority].Empty() {
		t.Fatal("request was not posted behind the write")
	}
	s.runPostedTasks()
	if s.availabilityState != goingAway || last.streamID != lastStreamID || !last.headersSent {
		t.Fatal("last HEADERS failed to activate the final stream")
	}
	if next.stream != nil || result != base.ERR_FAILED {
		t.Fatalf("posted request acquired a stream %v, error %v", next.stream != nil, result)
	}
}

func TestHeadersProducerWaitsForActivationAndReprioritization(t *testing.T) {
	s := writeTestSession(t, &shortFrameConn{}, 100)
	s.createdStreams = make(map[*spdyStream]struct{})
	s.streamHiWaterMark = 1
	create := func(priority base.RequestPriority) *spdyStream {
		st := newSpdyStream(s, priority, 100, 100)
		s.insertCreatedStream(st)
		st.SendRequestHeaders(headerblock.New(connectRequest.Headers), moreDataToSend)
		return st
	}
	first, second, removed := create(base.Low), create(base.Low), create(base.Highest)
	removed.Cancel(base.ERR_ABORTED)
	removed.SetPriority(base.Medium)
	if removed.priority != base.Highest {
		t.Fatal("reprioritized a canceled stream")
	}
	second.SetPriority(base.Medium)
	if s.streamHiWaterMark != 1 || len(s.createdStreams) != 2 || len(s.activeStreams) != 0 {
		t.Fatal("headers encoded or stream activated while queued")
	}
	for i, want := range []*spdyStream{second, first} {
		w, ok := s.writeQueue.dequeue()
		if !ok || w.stream != want || w.stream.requestHeaders == nil {
			t.Fatal("wrong queued stream", i)
		}
		s.insertActivatedStream(s.activateCreatedStream(w.stream))
		buffer := w.frameProducer.ProduceBuffer()
		frame := buffer.GetRemaining()
		if len(frame) < 9 || frame[3] != byte(decoder.Headers) || frame[8] != byte(2*i+1) || w.stream.requestHeaders != nil {
			t.Fatalf("out of order frame %x", frame)
		}
		buffer.Consume(len(frame))
	}
	if !s.writeQueue.isEmpty() {
		t.Fatal("cancelled headers were retained")
	}
}

func TestPostedAdmissionFollowsFinCompletion(t *testing.T) {
	s := writeTestSession(t, &shortFrameConn{}, 100)
	s.createdStreams = make(map[*spdyStream]struct{})
	s.maxConcurrentStreams = 1
	st := bindTestStream(newSpdyStream(s, base.DefaultPriority, 100, 100))
	st.streamID, st.ioState = 1, stateHalfClosedRemote
	st.endStreamState = endStreamReceived
	s.activeStreams[1] = st.spdyStream
	var next spdyStreamRequest
	if err := next.startRequest(s, base.DefaultPriority); err != base.ERR_IO_PENDING {
		t.Fatalf("unexpected admission: %v", err)
	}

	// CloseWrite issued a FIN before the automatic END_STREAM task ran.
	// The stream closes during its write callback and releases its slot.
	completed := false
	if rv := st.CloseWriteAsync(func(_ int, err error) {
		if err != nil || next.stream != nil {
			t.Fatalf("FIN completion %v, next stream %v", err, next.stream)
		}
		completed = true
	}); rv != base.ERR_IO_PENDING {
		t.Fatal(rv)
	}
	// This fixture consumes the posted write pump by hand.
	s.manual().tasks = s.manual().tasks[1:]
	pending, ok := s.writeQueue.dequeue()
	if !ok {
		t.Fatal("missing pending write")
	}
	buffer := pending.frameProducer.ProduceBuffer()
	size := buffer.GetRemainingSize()
	buffer.Consume(size)
	s.writeState = writeStateDoWriteComplete
	st.onFrameWriteComplete(decoder.Data, size)
	// A FIN has no payload write callback. Only CompleteStreamRequest
	// should be queued after the stream releases its slot.
	if !completed || !st.isClosed() || next.stream != nil || len(s.manual().tasks) != 1 {
		t.Fatal("stream admission ran inside FIN completion or a redundant task was posted")
	}
	s.runPostedTasks()
	if next.stream == nil || len(s.manual().tasks) != 0 {
		t.Fatal("stream admission did not resume after completion")
	}
}
