package http2

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

type continuousReadyReader struct {
	testutil.SSLClientSocket
	frame []byte
	reads int
}

func (r *continuousReadyReader) ReadIfReady(buf []byte, _ func(error)) (int, error) {
	r.reads++
	if r.reads > 5 {
		return 0, base.ERR_IO_PENDING
	}
	return copy(buf, r.frame), nil
}

func (*continuousReadyReader) CancelReadIfReady() error { return nil }

func TestDoReadLoopYieldLimits(t *testing.T) {
	// Each successful ReadIfReady feeds the framer one complete 8 KiB
	// extension frame. Neither 32 KiB nor exactly 20 ms yields the loop.
	var f wire.Framer
	frame := f.SerializeUnknown(wire.NewUnknownIR(0, 0xff, 0, make([]byte, 8192-decoder.FrameHeaderSize)))
	for _, tc := range []struct {
		name                      string
		expire                    bool
		wantReads, wantClockCalls int
	}{{"bytes", false, 5, 10}, {"time", true, 2, 5}} {
		t.Run(tc.name, func(t *testing.T) {
			s := writeTestSession(t, &shortFrameConn{}, 100)
			r := &continuousReadyReader{frame: frame, SSLClientSocket: testutil.SSLClientSocket{Conn: s.conn}}
			s.conn = r
			start := time.Unix(0, 0)
			clockCalls := 0
			s.timeFunc = func() time.Time {
				clockCalls++
				if r.reads == 0 {
					return start
				}
				if tc.expire && r.reads > 1 {
					return start.Add(20*time.Millisecond + time.Nanosecond)
				}
				return start.Add(20 * time.Millisecond)
			}
			if s.doReadLoop(nil) || s.readState != readStateDoRead || s.readBuffer != nil || s.availabilityState == draining {
				t.Fatalf("loop did not yield at a read boundary: %v", s.Err())
			}
			if r.reads != tc.wantReads || clockCalls != tc.wantClockCalls {
				t.Fatalf("reads %d, clock calls %d, want %d and %d", r.reads, clockCalls, tc.wantReads, tc.wantClockCalls)
			}
		})
	}
}

func TestPrefacePingClock(t *testing.T) {
	for _, mode := range []string{"ack", "read-then-idle", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			s := writeTestSession(t, &shortFrameConn{}, 100)
			start := time.Unix(0, 0)
			now := start.Add(10 * time.Second)
			s.timeFunc = func() time.Time { return now }
			s.lastReadTime = start
			s.nextPingID, s.pingInFlight = 1, false
			s.maybeSendPrefacePing()
			if s.pingInFlight || !s.writeQueue.isEmpty() {
				t.Fatal("sent a ping exactly at the idle threshold")
			}
			now = now.Add(time.Nanosecond)
			lastCheck := now
			s.maybeSendPrefacePing()
			s.maybeSendPrefacePing()
			var framer wire.Framer
			ping, ok := s.writeQueue.dequeue()
			if !ok || !bytes.Equal(ping.frameProducer.ProduceBuffer().GetRemaining(), framer.SerializePing(wire.NewPingIR(1))) ||
				!s.writeQueue.isEmpty() || !s.pingInFlight || s.nextPingID != 2 {
				t.Fatal("expected a single outstanding PING with ID 1")
			}
			read := func(frame []byte) {
				s.readBuffer = new([readBufferSize]byte)
				s.doReadComplete(copy(s.readBuffer[:], frame))
				s.readBuffer = nil
			}
			// Advance the delayed tasks explicitly, leaving their pending
			// state in place until CheckPingStatus runs.
			check := func() {
				t.Helper()
				if s.checkPingStatusTimer == nil || !s.checkPingStatusTimer.Stop() {
					t.Fatal("missing pending status check")
				}
				s.checkPingStatus(lastCheck)
				lastCheck = now
			}
			switch mode {
			case "ack":
				read(framer.SerializePing(&wire.PingIR{ID: 1, IsAck: true}))
				now = now.Add(10*time.Second + time.Nanosecond)
				s.maybeSendPrefacePing()
				if s.pingInFlight || !s.writeQueue.isEmpty() {
					t.Fatal("sent a second ping with the status check still pending")
				}
				check()
				if s.checkPingStatusTimer != nil {
					t.Fatal("acknowledged ping was rescheduled")
				}
				s.maybeSendPrefacePing()
				if !s.pingInFlight || s.nextPingID != 3 {
					t.Fatal("did not resume health checks after the acknowledgment")
				}
				return
			case "read-then-idle":
				now = now.Add(6 * time.Second)
				read(framer.SerializeUnknown(wire.NewUnknownIR(0, 0xff, 0, nil)))
				now = now.Add(4 * time.Second)
				check()
				if s.availabilityState != available || !s.pingInFlight {
					t.Fatal("recent input should postpone the check")
				}
				// At exactly the new timeout the first comparison is
				// false, but no data has arrived since the previous check.
				now = s.lastReadTime.Add(10 * time.Second)
			case "timeout":
				read(framer.SerializeUnknown(wire.NewUnknownIR(0, 0xff, 0, nil)))
				now = now.Add(10*time.Second + time.Nanosecond)
			}
			check()
			if s.Err() != base.ERR_HTTP2_PING_FAILED || s.checkPingStatusTimer != nil {
				t.Fatalf("missing ping failure: %v", s.Err())
			}
		})
	}
}

type readyPipe struct {
	testutil.SSLClientSocket
	first      bool
	syncResult []byte
	fallback   bool
	pending    chan func(error)
	cancel     chan struct{}
}

func (r *readyPipe) ReadIfReady(b []byte, cb func(error)) (int, error) {
	if len(b) != 8*1024 {
		return 0, base.ERR_INVALID_ARGUMENT
	}
	if !r.first {
		r.first = true
	} else if r.syncResult != nil {
		n := copy(b, r.syncResult)
		r.syncResult = nil
		return n, nil
	} else if r.fallback {
		r.fallback = false
		return 0, base.ERR_READ_IF_READY_NOT_IMPLEMENTED
	}
	r.pending <- cb
	return 0, base.ERR_IO_PENDING
}

func (r *readyPipe) CancelReadIfReady() error { close(r.cancel); return nil }

func (r *readyPipe) wait(t *testing.T, s *Session) func(error) {
	t.Helper()
	select {
	case cb := <-r.pending:
		return cb
	case <-s.done:
		t.Fatalf("ended before ReadIfReady: %v", s.Err())
	case <-time.After(2 * time.Second):
		t.Fatal("no ReadIfReady callback")
	}
	return nil
}

type eofReadySocket struct{ testutil.SSLClientSocket }

func (s *eofReadySocket) ReadIfReady([]byte, func(error)) (int, error) {
	return 0, nil
}

func TestSynchronousReadIfReadyEOF(t *testing.T) {
	s := writeTestSession(t, &shortFrameConn{}, 100)
	s.conn = &eofReadySocket{testutil.SSLClientSocket{Conn: s.conn}}
	if s.doReadLoop(nil) || s.Err() != base.ERR_CONNECTION_CLOSED || s.readBuffer != nil {
		t.Fatalf("a zero result must drain the session without waiting for a callback, got %v", s.Err())
	}
}

func TestDoReadLoopIfReady(t *testing.T) {
	for _, mode := range []string{"sync-and-fallback", "async-error", "async-eof", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			var f wire.Framer
			client, server := net.Pipe()
			r := &readyPipe{SSLClientSocket: testutil.SSLClientSocket{Conn: client}, pending: make(chan func(error), 1), cancel: make(chan struct{})}
			if mode == "sync-and-fallback" {
				r.syncResult = f.SerializePing(wire.NewPingIR(10))
				r.fallback = true
			}
			s, err := CreateAvailableSessionFromSocket(SessionKey{}, r, serverproperties.NewServerProperties())
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			defer server.Close()
			server.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := io.CopyN(io.Discard, server, int64(len(wire.ConnectionHeaderPrefix)+33+13)); err != nil {
				t.Fatal(err)
			}
			cb := r.wait(t, s)
			var want error = base.ERR_CONNECTION_RESET
			switch mode {
			case "sync-and-fallback":
				cb(nil)
				checkFrame(t, server, "000008060100000000000000000000000a")
				sendFrames(t, server, f.SerializePing(wire.NewPingIR(11)))
				checkFrame(t, server, "000008060100000000000000000000000b")
				cb = r.wait(t, s)
				cb(want)
			case "async-error":
				cb(want)
			case "async-eof":
				cb(io.EOF)
				want = base.ERR_CONNECTION_CLOSED
			case "cancel":
				s.Close()
				select {
				case <-r.cancel:
				case <-time.After(2 * time.Second):
					t.Fatal("pending readiness not cancelled")
				}
				want = net.ErrClosed
			}
			select {
			case <-s.done:
				if !errors.Is(s.Err(), want) {
					t.Fatalf("ended with %v, want %v", s.Err(), want)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("read loop did not terminate")
			}
		})
	}
}

func TestDoReadCompleteWithFinalFrames(t *testing.T) {
	var f wire.Framer
	for _, err := range []error{io.EOF, base.ERR_CONNECTION_RESET} {
		s := writeTestSession(t, &shortFrameConn{}, 100)
		s.readBuffer = new([readBufferSize]byte)
		n := copy(s.readBuffer[:], f.SerializePing(wire.NewPingIR(42)))
		s.completeSocketRead(n, err)
		want := err
		if err == io.EOF {
			want = base.ERR_CONNECTION_CLOSED
		}
		if s.availabilityState != draining || s.errorOnClose != want {
			t.Fatalf("read closed with %v", s.errorOnClose)
		}
		ack, ok := s.writeQueue.dequeue()
		if !ok || !bytes.Equal(ack.frameProducer.ProduceBuffer().GetRemaining(), f.SerializePing(&wire.PingIR{ID: 42, IsAck: true})) || !s.writeQueue.isEmpty() {
			t.Fatal("last complete PING was not acknowledged before drain")
		}
	}
}

func TestEndStreamAndWriteTaskOrder(t *testing.T) {
	for _, endFirst := range []bool{false, true} {
		conn := &shortFrameConn{failAt: -1}
		s := writeTestSession(t, conn, 100)
		low := newStream(s, spdy.Low, 0, 100)
		low.streamID, low.headersSent, low.ioState = 1, true, stateOpen
		s.activeStreams[1] = low
		if _, err := low.write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		high := newStream(s, spdy.Highest, 100, 100)
		high.streamID, high.headersSent, high.ioState = 3, true, stateOpen
		s.activeStreams[3] = high
		high.onHeadersReceived(statusBlock("200"))

		// WINDOW_UPDATE posts PumpWriteLoop for the stalled DATA.
		// A high-priority FIN can pass it only if posted earlier.
		var f wire.Framer
		update := f.SerializeWindowUpdate(wire.NewWindowUpdateIR(1, 8))
		end := f.SerializeData(&wire.DataIR{StreamID: 3, Fin: true})
		data := f.SerializeData(wire.NewDataIR(1, []byte("x")))
		input, want := [][]byte{update, end}, [][]byte{data, end}
		if endFirst {
			input, want = [][]byte{end, update}, [][]byte{end, data}
		}
		s.readBuffer = new([readBufferSize]byte)
		s.doReadComplete(copy(s.readBuffer[:], bytes.Join(input, nil)))
		s.runPostedReadTasks()
		s.mu.Lock()
		s.doWriteLoop()
		s.mu.Unlock()
		if !bytes.Equal(conn.sent.Bytes(), bytes.Join(want, nil)) {
			t.Fatalf("END_STREAM first %t, sent %x, want %x", endFirst, conn.sent.Bytes(), want)
		}
	}
}

func TestPostedDrainKeepsReadTaskOrder(t *testing.T) {
	s := writeTestSession(t, &shortFrameConn{}, 100)
	s.writeQueue.numQueuedCappedFrames = sessionMaxQueuedCappedFrames + 1
	s.writeState = writeStateDoWriteComplete // A blocked write cannot dispatch tasks.
	var before, after availabilityState
	s.mu.Lock()
	s.inReadCallback = true
	s.postTask(func() { before = s.availabilityState })
	s.OnPing(42, false) // The ACK exceeds the cap and posts DoDrainSession.
	s.postTask(func() { after = s.availabilityState })
	s.inReadCallback = false
	s.mu.Unlock()

	s.runPostedReadTasks()
	if before != goingAway || after != draining {
		t.Fatalf("states around posted drain = %v, %v", before, after)
	}
}

func TestPostedAdmissionRechecksConcurrentLimit(t *testing.T) {
	conn := &shortFrameConn{failAt: -1}
	s := writeTestSession(t, conn, 100)
	s.createdStreams = make(map[*Stream]struct{})
	s.readBuffer = new([readBufferSize]byte)
	request := new(streamRequest)
	if err := request.startRequest(s, spdy.DefaultPriority); err != base.ERR_IO_PENDING {
		t.Fatal(err)
	}
	var f wire.Framer
	allow := f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.MaxConcurrentStreams: 1}})
	hold := f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.MaxConcurrentStreams: 0}})
	// The first SETTINGS posts CompleteStreamRequest. Before it can run the
	// decoder sees another SETTINGS taking the slot back.
	n := copy(s.readBuffer[:], allow)
	n += copy(s.readBuffer[n:], hold)
	s.doReadComplete(n)
	s.runPostedReadTasks()
	s.mu.Lock()
	s.doWriteLoop()
	s.mu.Unlock()
	if len(s.createdStreams) != 0 || s.pendingCreateStreamQueues[spdy.DefaultPriority].Size() != 1 {
		t.Fatal("stream admitted despite the second SETTINGS")
	}
	s.doReadComplete(copy(s.readBuffer[:], allow))
	s.runPostedReadTasks()
	s.mu.Lock()
	s.doWriteLoop()
	s.mu.Unlock()
	stream := request.ReleaseStream().(*Stream)
	if _, created := s.createdStreams[stream]; !created || s.getNextPendingStreamRequest() != nil {
		t.Fatal("stream did not resume")
	}
	// SpdyStreamRequest has the slot. The socket queues its headers next.
	sendStatus := moreDataToSend
	if connectRequest.EndStream {
		sendStatus = noMoreDataToSend
	}
	stream.sendRequestHeaders(headerblock.New(connectRequest.Headers), sendStatus)
	if !bytes.Equal(conn.sent.Bytes(), bytes.Repeat(f.SerializeSettings(&wire.SettingsIR{IsAck: true}), 3)) {
		t.Fatalf("expected three SETTINGS acknowledgments, got %x", conn.sent.Bytes())
	}

	if w, ok := s.writeQueue.dequeue(); !ok || w.frameType != decoder.Headers || w.stream != stream || !s.writeQueue.isEmpty() {
		t.Fatal("expected exactly one HEADERS write after admission")
	}
}

func TestCancelPostedStreamRequest(t *testing.T) {
	conn := &shortFrameConn{failAt: -1}
	s := writeTestSession(t, conn, 100)
	s.createdStreams = make(map[*Stream]struct{})
	s.readBuffer = new([readBufferSize]byte)
	request := new(streamRequest)
	if err := request.startRequest(s, spdy.DefaultPriority); err != base.ERR_IO_PENDING {
		t.Fatal(err)
	}
	var f wire.Framer
	settings := f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.MaxConcurrentStreams: 1}})
	s.doReadComplete(copy(s.readBuffer[:], settings))
	if len(s.postedReadTasks) != 1 || request.session != s || !s.pendingCreateStreamQueues[spdy.DefaultPriority].Empty() {
		t.Fatal("missing posted request")
	}
	request.cancelRequest()
	s.runPostedReadTasks()
	s.mu.Lock()
	s.doWriteLoop()
	s.mu.Unlock()
	if request.stream != nil || request.session != nil || len(s.createdStreams) > 0 || len(s.postedReadTasks) > 0 {
		t.Fatal("cancelled request was reactivated")
	}
	if !bytes.Equal(conn.sent.Bytes(), f.SerializeSettings(&wire.SettingsIR{IsAck: true})) || !s.writeQueue.isEmpty() {
		t.Fatal("unexpected HEADERS after cancellation")
	}
}

func TestPendingAfterSettingsReducesLimitBelowActive(t *testing.T) {
	s := writeTestSession(t, &shortFrameConn{}, 100)
	s.createdStreams = make(map[*Stream]struct{})
	s.maxConcurrentStreams = 1
	var first, second, third streamRequest
	if first.startRequest(s, spdy.Low) != nil || second.startRequest(s, spdy.Low) != base.ERR_IO_PENDING || third.startRequest(s, spdy.Highest) != base.ERR_IO_PENDING {
		t.Fatal("initial admission")
	}
	s.inReadCallback = true
	s.handleSetting(decoder.MaxConcurrentStreams, 0)
	s.inReadCallback = false
	if len(s.postedReadTasks) != 2 {
		t.Fatal("expected both waiters to be posted")
	}
	firstTask := s.postedReadTasks[0]
	s.postedReadTasks[0] = func() {
		firstTask()
		if s.pendingCreateStreamQueues[spdy.Highest].Empty() || s.pendingCreateStreamQueues[spdy.Highest].Front() != &third || !s.pendingCreateStreamQueues[spdy.Low].Empty() {
			t.Fatal("waiters not posted in descending priority")
		}
	}
	s.runPostedReadTasks()
	if len(s.createdStreams) != 1 || s.pendingCreateStreamQueues[spdy.Highest].Size() != 1 || s.pendingCreateStreamQueues[spdy.Low].Size() != 1 {
		t.Fatal("admitted a stream above the new limit")
	}
	second.cancelRequest()
	third.cancelRequest()
	first.ReleaseStream().(*Stream).cancel(base.ERR_ABORTED)
}

func TestPendingAfterLimitReductionAndLocalClose(t *testing.T) {
	for _, state := range []writeState{writeStateIdle, writeStateDoWriteComplete} {
		s := writeTestSession(t, &shortFrameConn{}, 100)
		s.createdStreams = make(map[*Stream]struct{})
		s.maxConcurrentStreams = 2
		var first, second, low, high streamRequest
		if first.startRequest(s, spdy.DefaultPriority) != nil || second.startRequest(s, spdy.DefaultPriority) != nil ||
			low.startRequest(s, spdy.Low) != base.ERR_IO_PENDING || high.startRequest(s, spdy.Highest) != base.ERR_IO_PENDING {
			t.Fatal("initial stream admission")
		}
		s.inReadCallback = true
		s.handleSetting(decoder.MaxConcurrentStreams, 0)
		s.inReadCallback = false
		s.runPostedReadTasks()

		// Cancel a created stream outside the read loop, while the pool
		// is still over the new limit. A failed retry queues the request
		// again but cannot be picked up a second time by this dispatch.
		s.writeState = state
		first.ReleaseStream().(*Stream).cancel(base.ERR_ABORTED)
		if len(s.createdStreams) != 1 || s.pendingCreateStreamQueues[spdy.Low].Size() != 1 ||
			s.pendingCreateStreamQueues[spdy.Highest].Size() != 1 || low.stream != nil || high.stream != nil {
			t.Fatalf("lost or admitted a request after lowering the limit, write state %d", state)
		}
		second.ReleaseStream().(*Stream).cancel(base.ERR_ABORTED)
		s.inReadCallback = true
		s.handleSetting(decoder.MaxConcurrentStreams, 1)
		s.inReadCallback = false
		s.runPostedReadTasks()
		if high.stream == nil || low.stream != nil || len(s.createdStreams) != 1 {
			t.Fatal("first new slot went to the wrong request")
		}
		high.ReleaseStream().(*Stream).cancel(base.ERR_ABORTED)
		if low.stream == nil || s.getNextPendingStreamRequest() != nil {
			t.Fatal("remaining request did not resume")
		}
		low.ReleaseStream().(*Stream).cancel(base.ERR_ABORTED)
	}
}

func TestSessionInitialSettingsAndHandshakeState(t *testing.T) {
	settings := addDefaultHTTP2Settings(wire.SettingsMap{decoder.InitialWindowSize: 12345, decoder.HeaderTableSize: 777, decoder.EnablePush: 1})
	s := newSession(SessionKey{}, serverproperties.NewServerProperties(), settings)
	s.initializeWithSocket(&testutil.SSLClientSocket{Conn: &shortFrameConn{}}, nil)
	if s.maxHeaderTableSize != 777 || s.initialSettings[decoder.EnablePush] != 0 || s.initialSettings[decoder.MaxHeaderListSize] != maxHeaderListSize {
		t.Fatal("bad initial settings", s.initialSettings)
	}
	var r streamRequest
	if err := r.startRequest(s, spdy.DefaultPriority); err != nil {
		t.Fatal(err)
	}
	st := r.ReleaseStream().(*Stream)
	if st.maxRecvWindowSize != 12345 || st.recvWindowSize != 12345 {
		t.Fatal(st.maxRecvWindowSize, st.recvWindowSize)
	}
	st.cancel(base.ERR_ABORTED)
	for _, tc := range []struct {
		state availabilityState
		err   error
	}{{goingAway, base.ERR_FAILED}, {draining, base.ERR_CONNECTION_CLOSED}} {
		s.availabilityState = tc.state
		if err := r.startRequest(s, spdy.DefaultPriority); err != tc.err || r.stream != nil || r.done != nil {
			t.Fatalf("state %v err %v", tc.state, err)
		}
		r.cancelRequest()
	}
}

func TestDiscardAfterFramerDetached(t *testing.T) {
	s := writeTestSession(t, &shortFrameConn{}, 100)
	s.sessionRecvWindowSize = 100
	st := newStream(s, spdy.DefaultPriority, 100, 100)
	st.streamID, st.ioState, st.responseState = 1, stateOpen, readyForDataOrTrailers
	s.activeStreams[st.streamID] = st
	s.OnStreamFrameData(st.streamID, []byte("late"))
	s.doDrainSession(base.ERR_CONNECTION_CLOSED, "")
	s.bufferedSpdyFramer = nil
	st.readBufferQueue.Clear()
	if s.sessionRecvWindowSize != 96 || s.sessionUnackedRecvWindowBytes != 0 || !s.writeQueue.isEmpty() {
		t.Fatal("detached session received a window callback")
	}
}
