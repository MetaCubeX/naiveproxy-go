package http

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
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

func (r *continuousReadyReader) ReadIfReady(buf []byte, _ func(int, error)) (int, error) {
	r.reads++
	if r.reads > 5 {
		return 0, base.ERR_IO_PENDING
	}
	return copy(buf, r.frame), nil
}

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
			r := &continuousReadyReader{frame: frame, SSLClientSocket: testutil.SSLClientSocket{Conn: s.socket.(*synchronousFrameSocket).Conn}}
			s.socket = r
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
			if err := s.doReadLoop(readStateDoRead, 0, nil); err != base.ERR_IO_PENDING {
				t.Fatalf("yield returned %v", err)
			}
			if s.readState != readStateDoRead || s.readBuffer != nil || s.availabilityState == draining {
				t.Fatalf("loop did not yield at a read boundary: %v", s.Err())
			}
			if r.reads != tc.wantReads || clockCalls != tc.wantClockCalls {
				t.Fatalf("reads %d, clock calls %d, want %d and %d", r.reads, clockCalls, tc.wantReads, tc.wantClockCalls)
			}
		})
	}
}

func TestPrefacePingClock(t *testing.T) {
	for _, mode := range []string{"ack", "drain", "read-then-idle", "timeout"} {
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
			// Advance the delayed tasks explicitly, leaving their pending
			// state in place until CheckPingStatus runs.
			check := func() {
				t.Helper()
				if !s.checkPingStatusTimer.IsValid() {
					t.Fatal("missing pending status check")
				}
				s.checkPingStatusTimer.CancelTask()
				s.checkPingStatus(lastCheck)
				lastCheck = now
			}
			switch mode {
			case "ack":
				s.readTestFrames(framer.SerializePing(&wire.PingIR{ID: 1, IsAck: true}))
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
			case "drain":
				pending := s.checkPingStatusTimer
				if !pending.IsValid() {
					t.Fatal("missing status check before drain")
				}
				s.doDrainSession(base.ERR_CONNECTION_CLOSED, "Connection closed")
				if pending.IsValid() || s.checkPingStatusTimer != nil {
					t.Fatal("draining the session must cancel the pending status check")
				}
				return
			case "read-then-idle":
				now = now.Add(6 * time.Second)
				s.readTestFrames(framer.SerializeUnknown(wire.NewUnknownIR(0, 0xff, 0, nil)))
				now = now.Add(4 * time.Second)
				check()
				if s.availabilityState != available || !s.pingInFlight {
					t.Fatal("recent input should postpone the check")
				}
				// At exactly the new timeout the first comparison is
				// false, but no data has arrived since the previous check.
				now = s.lastReadTime.Add(10 * time.Second)
			case "timeout":
				s.readTestFrames(framer.SerializeUnknown(wire.NewUnknownIR(0, 0xff, 0, nil)))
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
	readErr    error
}

func (r *readyPipe) ReadIfReady(b []byte, cb func(int, error)) (int, error) {
	if len(b) != 8*1024 {
		return 0, base.ERR_INVALID_ARGUMENT
	}
	if r.readErr != nil {
		return 0, r.readErr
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
	// SSLClientSocketImpl reports readiness first. The next ReadIfReady
	// returns the buffered error or EOF, just like buffered payload.
	r.pending <- func(err error) {
		r.readErr = err
		cb(0, nil)
	}
	return 0, base.ERR_IO_PENDING
}

func (r *readyPipe) wait(t *testing.T, s *spdySession) func(error) {
	t.Helper()
	select {
	case cb := <-r.pending:
		return func(err error) {
			s.runner.PostTask(func() { cb(err) })
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no ReadIfReady callback")
	}
	return nil
}

type eofReadySocket struct{ testutil.SSLClientSocket }

func (s *eofReadySocket) ReadIfReady([]byte, func(int, error)) (int, error) {
	return 0, nil
}

func TestSynchronousReadIfReadyEOF(t *testing.T) {
	s := writeTestSession(t, &shortFrameConn{}, 100)
	s.socket = &eofReadySocket{testutil.SSLClientSocket{Conn: s.socket.(*synchronousFrameSocket).Conn}}
	s.doReadLoop(readStateDoRead, 0, nil)
	if s.Err() != base.ERR_CONNECTION_CLOSED || s.readBuffer != nil {
		t.Fatalf("a zero result must drain the session without waiting for a callback, got %v", s.Err())
	}
}

func TestDoReadLoopIfReady(t *testing.T) {
	for _, mode := range []string{"sync-and-fallback", "async-error", "async-eof", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			var f wire.Framer
			client, server := net.Pipe()
			r := &readyPipe{SSLClientSocket: testutil.SSLClientSocket{Conn: client}, pending: make(chan func(error), 1)}
			if mode == "sync-and-fallback" {
				r.syncResult = f.SerializePing(wire.NewPingIR(10))
				r.fallback = true
			}
			pool := testSessionPool(t, serverproperties.NewServerProperties())
			r.Runner = pool.runner
			s, err := createTestSession(t, SpdySessionKey{}, r, pool)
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
				cb(nil) // A posted readiness notification may outlive the socket.
				want = net.ErrClosed
			}
			// The readiness callback was posted before this sequence barrier.
			if !errors.Is(s.Err(), want) {
				t.Fatalf("ended with %v, want %v", s.Err(), want)
			}
			if len(r.pending) != 0 {
				t.Fatal("started another read after the session drained")
			}
		})
	}
}

func TestDoReadCompleteWithFinalFrames(t *testing.T) {
	var f wire.Framer
	for _, err := range []error{io.EOF, base.ERR_CONNECTION_RESET} {
		runner := testutil.NewTaskRunner()
		t.Cleanup(runner.Close)
		raw := &finalReadSocket{
			Conn:     &shortFrameConn{},
			data:     string(f.SerializePing(wire.NewPingIR(42))),
			finalErr: err,
		}
		s := writeTestSession(t, raw, 100)
		s.socket = &testutil.SSLClientSocket{Conn: raw, Runner: runner}
		s.timeFunc = func() time.Time { return time.Unix(0, 0) }
		s.readBuffer = new([readBufferSize]byte)
		s.readState = readStateDoReadComplete
		// Enter the read loop with a real socket completion. The next
		// read must return the saved error without touching the wire.
		n, rv := testutil.Await(runner, func(done func(int, error)) (int, error) {
			return s.socket.ReadAsync(s.readBuffer[:], done)
		})
		s.pumpReadLoop(readStateDoReadComplete, n, rv)
		if raw.reads != 1 {
			t.Fatalf("read past the terminal frame: %d reads", raw.reads)
		}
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
		low := bindTestStream(newSpdyStream(s, base.Low, 0, 100))
		low.streamID, low.ioState = 1, stateOpen
		s.activeStreams[1] = low.spdyStream
		if _, err := low.WriteAsync([]byte("x"), func(int, error) {}); err != base.ERR_IO_PENDING {
			t.Fatal(err)
		}
		high := bindTestStream(newSpdyStream(s, base.Highest, 100, 100))
		high.streamID, high.ioState = 3, stateOpen
		s.activeStreams[3] = high.spdyStream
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
		s.readTestFrames(input...)
		s.runPostedTasks()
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
	s.runner.PostTask(func() { before = s.availabilityState })
	// The ACK exceeds the cap and posts DoDrainSession.
	var framer wire.Framer
	s.readTestFrames(framer.SerializePing(wire.NewPingIR(42)))
	s.runner.PostTask(func() { after = s.availabilityState })

	s.runPostedTasks()
	if before != goingAway || after != draining {
		t.Fatalf("states around posted drain = %v, %v", before, after)
	}
}

func TestPostedAdmissionRechecksConcurrentLimit(t *testing.T) {
	conn := &shortFrameConn{failAt: -1}
	s := writeTestSession(t, conn, 100)
	s.createdStreams = make(map[*spdyStream]struct{})
	request := new(spdyStreamRequest)
	if err := request.startRequest(s, base.DefaultPriority); err != base.ERR_IO_PENDING {
		t.Fatal(err)
	}
	var f wire.Framer
	allow := f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.MaxConcurrentStreams: 1}})
	hold := f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.MaxConcurrentStreams: 0}})
	// The first SETTINGS posts CompleteStreamRequest. Before it can run the
	// decoder sees another SETTINGS taking the slot back.
	s.readTestFrames(allow, hold)
	s.runPostedTasks()
	if len(s.createdStreams) != 0 || s.pendingCreateStreamQueues[base.DefaultPriority].Size() != 1 {
		t.Fatal("stream admitted despite the second SETTINGS")
	}
	s.readTestFrames(allow)
	s.runPostedTasks()
	stream := request.ReleaseStream()
	if _, created := s.createdStreams[stream]; !created || s.getNextPendingStreamRequest() != nil {
		t.Fatal("stream did not resume")
	}
	// SpdyStreamRequest has the slot. The socket queues its headers next.
	sendStatus := moreDataToSend
	if connectRequest.EndStream {
		sendStatus = noMoreDataToSend
	}
	stream.SendRequestHeaders(headerblock.New(connectRequest.Headers), sendStatus)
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
	s.createdStreams = make(map[*spdyStream]struct{})
	request := new(spdyStreamRequest)
	if err := request.startRequest(s, base.DefaultPriority); err != base.ERR_IO_PENDING {
		t.Fatal(err)
	}
	var f wire.Framer
	settings := f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.MaxConcurrentStreams: 1}})
	s.readTestFrames(settings)
	if len(s.manual().tasks) != 2 || request.session != s || !s.pendingCreateStreamQueues[base.DefaultPriority].Empty() {
		t.Fatal("missing posted request")
	}
	request.CancelRequest()
	s.runPostedTasks()
	if request.stream != nil || request.session != nil || len(s.createdStreams) > 0 || len(s.manual().tasks) > 0 {
		t.Fatal("cancelled request was reactivated")
	}
	if !bytes.Equal(conn.sent.Bytes(), f.SerializeSettings(&wire.SettingsIR{IsAck: true})) || !s.writeQueue.isEmpty() {
		t.Fatal("unexpected HEADERS after cancellation")
	}
}

func TestCancelAndReusePostedStreamRequest(t *testing.T) {
	s := writeTestSession(t, &shortFrameConn{}, 100)
	var r spdyStreamRequest
	if err := r.startRequest(s, base.Low); err != base.ERR_IO_PENDING {
		t.Fatal(err)
	}
	s.handleSetting(decoder.MaxConcurrentStreams, 1)
	r.CancelRequest()
	s.handleSetting(decoder.MaxConcurrentStreams, 0)
	if err := r.startRequest(s, base.Highest); err != base.ERR_IO_PENDING {
		t.Fatal(err)
	}

	// The first request's completion must not queue the new request again.
	s.runPostedTasks()
	if s.getNextPendingStreamRequest() != &r || s.getNextPendingStreamRequest() != nil {
		t.Fatal("stale completion changed the pending queue")
	}
}

func TestPendingAfterSettingsReducesLimitBelowActive(t *testing.T) {
	s := writeTestSession(t, &shortFrameConn{}, 100)
	s.createdStreams = make(map[*spdyStream]struct{})
	s.maxConcurrentStreams = 1
	var first, second, third spdyStreamRequest
	if first.startRequest(s, base.Low) != nil || second.startRequest(s, base.Low) != base.ERR_IO_PENDING || third.startRequest(s, base.Highest) != base.ERR_IO_PENDING {
		t.Fatal("initial admission")
	}
	s.handleSetting(decoder.MaxConcurrentStreams, 0)
	if len(s.manual().tasks) != 2 {
		t.Fatal("expected both waiters to be posted")
	}
	firstTask := s.manual().tasks[0]
	s.manual().tasks[0] = func() {
		firstTask()
		if s.pendingCreateStreamQueues[base.Highest].Empty() || s.pendingCreateStreamQueues[base.Highest].Front() != &third || !s.pendingCreateStreamQueues[base.Low].Empty() {
			t.Fatal("waiters not posted in descending priority")
		}
	}
	s.runPostedTasks()
	if len(s.createdStreams) != 1 || s.pendingCreateStreamQueues[base.Highest].Size() != 1 || s.pendingCreateStreamQueues[base.Low].Size() != 1 {
		t.Fatal("admitted a stream above the new limit")
	}
	second.CancelRequest()
	third.CancelRequest()
	first.ReleaseStream().Cancel(base.ERR_ABORTED)
}

func TestPendingAfterLimitReductionAndLocalClose(t *testing.T) {
	for _, state := range []writeState{writeStateIdle, writeStateDoWriteComplete} {
		s := writeTestSession(t, &shortFrameConn{}, 100)
		s.createdStreams = make(map[*spdyStream]struct{})
		s.maxConcurrentStreams = 2
		var first, second, low, high spdyStreamRequest
		if first.startRequest(s, base.DefaultPriority) != nil || second.startRequest(s, base.DefaultPriority) != nil ||
			low.startRequest(s, base.Low) != base.ERR_IO_PENDING || high.startRequest(s, base.Highest) != base.ERR_IO_PENDING {
			t.Fatal("initial stream admission")
		}
		s.handleSetting(decoder.MaxConcurrentStreams, 0)
		s.runPostedTasks()

		// Cancel a created stream outside the read loop, while the pool
		// is still over the new limit. A failed retry queues the request
		// again but cannot be picked up a second time by this dispatch.
		s.writeState = state
		first.ReleaseStream().Cancel(base.ERR_ABORTED)
		s.runPostedTasks()
		if len(s.createdStreams) != 1 || s.pendingCreateStreamQueues[base.Low].Size() != 1 ||
			s.pendingCreateStreamQueues[base.Highest].Size() != 1 || low.stream != nil || high.stream != nil {
			t.Fatalf("lost or admitted a request after lowering the limit, write state %d", state)
		}
		second.ReleaseStream().Cancel(base.ERR_ABORTED)
		s.runPostedTasks()
		s.handleSetting(decoder.MaxConcurrentStreams, 1)
		s.runPostedTasks()
		if high.stream == nil || low.stream != nil || len(s.createdStreams) != 1 {
			t.Fatal("first new slot went to the wrong request")
		}
		high.ReleaseStream().Cancel(base.ERR_ABORTED)
		s.runPostedTasks()
		if low.stream == nil || s.getNextPendingStreamRequest() != nil {
			t.Fatal("remaining request did not resume")
		}
		low.ReleaseStream().Cancel(base.ERR_ABORTED)
	}
}

func TestSessionInitialSettingsAndHandshakeState(t *testing.T) {
	settings := addDefaultHTTP2Settings(wire.SettingsMap{decoder.InitialWindowSize: 12345, decoder.HeaderTableSize: 777, decoder.EnablePush: 1})
	s := newSpdySession(SpdySessionKey{}, serverproperties.NewServerProperties(), sessionMaxRecvWindowSize, settings)
	s.runner = newManualRunner()
	s.initializeWithSocket(&testutil.SSLClientSocket{Conn: &shortFrameConn{}}, poolForTestSession(s))
	if len(s.manual().tasks) != 2 || s.writeState != writeStateDoWrite {
		t.Fatal("initialization must post the preface write and the first read")
	}
	if s.maxHeaderTableSize != 777 || s.initialSettings[decoder.EnablePush] != 0 || s.initialSettings[decoder.MaxHeaderListSize] != maxHeaderListSize {
		t.Fatal("bad initial settings", s.initialSettings)
	}
	var r spdyStreamRequest
	if err := r.startRequest(s, base.DefaultPriority); err != nil {
		t.Fatal(err)
	}
	st := r.ReleaseStream()
	if st.maxRecvWindowSize != 12345 || st.recvWindowSize != 12345 {
		t.Fatal(st.maxRecvWindowSize, st.recvWindowSize)
	}
	st.Cancel(base.ERR_ABORTED)
	for _, tc := range []struct {
		state availabilityState
		err   error
	}{{goingAway, base.ERR_FAILED}, {draining, base.ERR_CONNECTION_CLOSED}} {
		s.availabilityState = tc.state
		if err := r.startRequest(s, base.DefaultPriority); err != tc.err || r.stream != nil || r.callback != nil {
			t.Fatalf("state %v err %v", tc.state, err)
		}
		r.CancelRequest()
	}
}

func TestDiscardAfterSessionDestroyed(t *testing.T) {
	s := writeTestSession(t, &shortFrameConn{}, 100)
	s.sessionRecvWindowSize = 100
	st := bindTestStream(newSpdyStream(s, base.DefaultPriority, 100, 100))
	st.streamID, st.ioState, st.responseState = 1, stateOpen, readyForDataOrTrailers
	s.activeStreams[st.streamID] = st.spdyStream
	var framer wire.Framer
	s.readTestFrames(framer.SerializeData(wire.NewDataIR(st.streamID, []byte("late"))))
	s.doDrainSession(base.ERR_CONNECTION_CLOSED, "")
	s.runPostedTasks()
	if !s.transportClosed || st.readBufferQueue.IsEmpty() {
		t.Fatal("expected buffered DATA to outlive the session")
	}
	st.readBufferQueue.Clear()
	if s.sessionRecvWindowSize != 96 || s.sessionUnackedRecvWindowBytes != 0 || !s.writeQueue.isEmpty() {
		t.Fatal("destroyed session received a window callback")
	}
}
