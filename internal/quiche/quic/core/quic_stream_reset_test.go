package core

import (
	"testing"
	"time"
)

func TestStreamDirectionWindows(t *testing.T) {
	s := activeTestSession(t)
	c := s.config()
	c.initialMaxStreamDataBytesOutgoingBidirectional.setSendValue(11)
	c.initialMaxStreamDataBytesIncomingBidirectional.setSendValue(22)
	c.initialMaxStreamDataBytesUnidirectional.setSendValue(33)
	c.initialMaxStreamDataBytesOutgoingBidirectional.setReceivedValue(44)
	c.initialMaxStreamDataBytesIncomingBidirectional.setReceivedValue(55)
	c.initialMaxStreamDataBytesUnidirectional.setReceivedValue(66)
	for _, test := range []struct {
		id            uint32
		local, remote uint64
	}{{0, 11, 44}, {1, 22, 55}, {2, 33, 66}, {3, 33, 66}} {
		ctrl := streamFlowController(test.id, s)
		if ctrl.receiveWindowOffset != test.local || ctrl.sendWindowOffset != test.remote {
			t.Fatal(test, ctrl.receiveWindowOffset, ctrl.sendWindowOffset)
		}
	}
	c.initialMaxStreamDataBytesUnidirectional.hasReceiveValue = false
	if got := getReceivedFlowControlWindow(s, 3); got != 0 {
		t.Fatal("missing limit", got)
	}
}

func TestResetStreamErrorRepresentations(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	if !st.streamError.ok() || st.streamError.ietfApplicationCode != 0x100 {
		t.Fatal("initial error", st.streamError)
	}
	code := resetErrorFromInternal(rErrorProcessingStream)
	if resetErrorFromIETF(code.ietfApplicationCode).internal == code.internal {
		t.Fatal("test requires a lossy mapping")
	}
	st.ResetWithError(code)
	if st.streamError != code {
		t.Fatal("internal code lost on reset", st.streamError)
	}
	frames := s.controlFrameManager.testFrames()
	if len(frames) != 2 || frames[0].stopSendingFrame.error() != code || frames[1].rstStreamFrame.error() != code {
		t.Fatal("control frames lost reset reason", frames)
	}

	s = activeTestSession(t)
	st = s.createStream(0)
	const unknown = uint64(1)<<57 | 7
	peer := peerPacket(t, s, 1, stopSendingFrame{streamID: st.id, ietfErrorCode: unknown}.quicFrame())
	s.processUDPPacket(s.reader, peer, s.stats.start)
	if s.err != nil {
		t.Fatal(s.err)
	}
	if st.streamError.internal != rStreamUnknownApplicationErrorCode || st.streamError.ietfApplicationCode != unknown {
		t.Fatal("peer code lost", st.streamError)
	}
	rst := s.controlFrameManager.controlFrames.Front()
	if rst.typ != frameRSTStream || rst.rstStreamFrame.error() != st.streamError {
		t.Fatal("unknown peer error did not round trip", rst)
	}
}

func TestResetFlushesPendingStreamPacket(t *testing.T) {
	for _, code := range []uint64{0x100, 0x10c} {
		s := activeTestSession(t)
		st := s.createStream(0)
		st.WriteOrBufferData([]byte("pending"), false)
		if err := st.session.err; err != nil {
			t.Fatal(err)
		}
		f := s.captureFlusher(s.stats.start)
		s.onCanWrite()
		if !s.packetCreator.hasPendingStreamFramesOfStream(st.id) {
			t.Fatal("missing pending stream packet")
		}
		st.CancelWrite(code)
		noError := code == 0x100
		if s.packetCreator.hasPendingStreamFramesOfStream(st.id) != noError || st.isWaitingForAcks() != noError {
			t.Fatal("reset flush policy", code, s.err, st.isWaitingForAcks())
		}
		wire := f.capture()
		if s.err != nil || len(wire) == 0 {
			t.Fatal("empty packet", code, s.err)
		}
		k := testPeerFramer(s.framer)
		_, plain, tail := readPacket(t, k, wire)
		framer := newQuicFramer()
		r := newReader(plain)
		var frames []quicFrame
		err := framer.collectIETFFrameData(&r, application, func(frame quicFrame) error {
			frames = append(frames, frame)
			return nil
		})
		if err != nil || len(tail) != 0 ||
			len(frames) != 2 ||
			frames[0].typ != frameStream ||
			string(frames[0].streamFrame.dataBuffer) != "pending" ||
			frames[1].typ != frameRSTStream || frames[1].rstStreamFrame.byteOffset != 7 ||
			frames[1].rstStreamFrame.ietfErrorCode != code {
			t.Fatal("pending stream data and reset ordering", code, err, frames)
		}
		frame := frames[0]
		if !s.isFrameOutstanding(frame) {
			t.Fatal("half-closed stream lost pending data", code)
		}
		s.onFrameLost(frame)
		if !st.hasPendingRetransmission() {
			t.Fatal("late loss ignored", code)
		}
		if !s.onFrameAcked(frame, 0, time.Time{}, false) || st.isWaitingForAcks() || st.hasPendingRetransmission() || s.stats.applicationDataAcked != 7 {
			t.Fatal("reset dropped late ACK", code, s.err)
		}
		st.CancelRead(code)
		if len(s.closedStreams) != 1 || s.closedStreams[0] != st || s.streamMap[st.id] != nil || st.sendBuffer.streamOffset != 7 || st.BufferedDataBytes() != 0 {
			t.Fatal("fully closed stream destroyed inside callback", code)
		}
		s.cleanUpClosedStreams()
		if s.streamMap[st.id] != nil || st.sendBuffer.streamOffset != 0 {
			t.Fatal("fully closed stream retained send state", code)
		}
	}
}

func TestResetWithErrorAbandonsOutstandingFin(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	st.finSent, st.finOutstanding = true, true
	st.closeWriteSide()
	st.CancelRead(0x10c)
	if !st.isZombie() || s.numZombieStreams != 1 {
		t.Fatal("stream should be waiting for the FIN acknowledgement")
	}
	s.streamsWithPendingRetransmission.Insert(st.id, true)
	st.ResetWithError(resetErrorFromIETF(0x10c))
	if !st.rstSent || st.isWaitingForAcks() || s.streamMap[st.id] != nil ||
		!s.streamsWithPendingRetransmission.Empty() || s.numZombieStreams != 0 {
		t.Fatal("reset kept a closed stream waiting for retransmission")
	}
}

func TestClosedStreamCleanupAfterFinalAck(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	st.setTestClientStream(nil, nil)

	st.finSent, st.finOutstanding = true, true
	st.closeWriteSide()
	st.CancelRead(0x10c)
	if !st.isZombie() || s.streamMap[0] != st || len(s.closedStreams) != 0 {
		t.Fatal("unacknowledged FIN on the closed stream list")
	}
	s.streamsWithPendingRetransmission.Insert(0, true)
	if !s.onFrameAcked(streamFrame{streamID: 0, fin: true}.quicFrame(), 0, s.stats.start, false) {
		t.Fatal("missing FIN acknowledgement")
	}
	if s.streamMap[0] != nil || !s.streamsWithPendingRetransmission.Empty() || len(s.closedStreams) != 1 || s.numZombieStreams != 0 ||
		s.writeBlockedStreams.priorityWriteScheduler.streamInfos[0] == nil || st.ClientStream() == nil {
		t.Fatal("stream lifetime ended at the wrong point in the ACK callback")
	}
	s.closedStreamsCleanUpAlarm.fire()
	if len(s.closedStreams) != 0 || s.writeBlockedStreams.priorityWriteScheduler.streamInfos[0] != nil || st.ClientStream() != nil || st.sequencer.isClosed() {
		t.Fatal("closed stream kept callbacks or acquired a synthetic EOF")
	}
}

func TestSessionCloseVisitsNonStaticAndZombieStreams(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	zombie := s.createStream(4)
	static := newStream(2, s, true)
	s.ActivateStream(static)
	zombie.OnStreamFrame(streamFrame{streamID: 4, fin: true})
	if err := zombie.session.err; err != nil {
		t.Fatal(err)
	}
	zombie.frameHandler().CloseReadSide()
	zombie.finSent = true
	zombie.finOutstanding = true
	zombie.closeWriteSide()
	if !zombie.isZombie() || s.numZombieStreams != 1 {
		t.Fatal("zombie setup")
	}
	visited := 0
	s.performActionOnNonStaticStreams(func(*Stream) bool { visited++; return false })
	if visited != 1 {
		t.Fatal("early completion", visited)
	}
	s.closeConnection(qInternalError, "closed", sendConnectionClosePacket)
	s.releaseTransportState()
	if s.closedStreamsCleanUpAlarm.isSet() || !s.closedStreamsCleanUpAlarm.isPermanentlyCancelled() {
		t.Fatal("cleanup alarm survived session teardown")
	}
	if !st.readSideClosed || !st.writeSideClosed || st.connectionError != qInternalError || st.streamError != resetErrorFromInternal(rStreamConnectionError) {
		t.Fatal("open stream not closed", st.streamError, st.connectionError)
	}
	if zombie.isZombie() || zombie.connectionError != qNoError || static.connectionError != qNoError || s.numZombieStreams != 0 || len(s.streamMap) != 0 || s.closedStreams != nil {
		t.Fatal("closure altered an already closed or static stream")
	}
}

func TestPendingStreamPromotionPreservesReceiveState(t *testing.T) {
	s := activeTestSession(t)
	pending := newPendingStream(3, s)
	pending.creationTime = s.stats.start.Add(-time.Millisecond)
	pending.onStreamFrame(streamFrame{streamID: 3, dataLength: 3, dataBuffer: []byte("abc"), fin: true})
	if err := pending.session.err; err != nil {
		t.Fatal(err)
	}
	pending.sequencer.MarkConsumed(1)
	stream := newStreamFromPending(pending, true)
	if stream != &pending.Stream || !stream.isStatic || stream.typ != readUnidirectional ||
		!stream.writeSideClosed || !stream.finSent || !stream.finReceived || stream.pendingDuration < time.Millisecond ||
		stream.streamBytesRead != 3 || stream.flowController.bytesConsumed != 1 || string(stream.sequencer.GetReadableRegion()) != "bc" {
		t.Fatal("lost pending stream state")
	}
	registered := s.writeBlockedStreams.staticStreamCollection.streams
	if len(registered) != 1 || registered[0].id != 3 || registered[0].isBlocked {
		t.Fatal("pending stream missing from static list")
	}
}

// QuicSpdyStream::OnStreamReset runs before QuicStream::OnStreamReset,
// including repeated frames and a final offset rejected by flow control.
func TestStreamResetDispatch(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	var resets, closed int
	callbacks := &testClientStream{reset: func() {
		if st.readSideClosed != (resets > 0) || st.rstReceived != (resets > 0) || st.flowController.highestReceivedByteOffset != 0 {
			t.Error("base stream ran before decoder")
		}
		resets++
	}, close: func() {
		if !st.WriteSideClosed() {
			t.Error("close before write side")
		}
		closed++
	}}
	callbacks.Stream = st
	st.SetClientStream(callbacks)
	rst := rstStreamFrame{streamID: st.id, ietfErrorCode: 0x10c}.quicFrame()
	stop := stopSendingFrame{streamID: st.id, ietfErrorCode: 0x10c}.quicFrame()
	if err := s.receiveTestFrames(t, 1, rst, rst, stop); err != nil || resets != 2 || closed != 1 {
		t.Fatalf("resets %d, closes %d, err %v", resets, closed, err)
	}

	st = s.createStream(4)
	callbacks.Stream = st
	st.SetClientStream(callbacks)
	resets = 0
	s.onRSTStream(rstStreamFrame{streamID: st.id, ietfErrorCode: 0x10c, byteOffset: st.flowController.receiveWindowOffset + 1})
	if e, ok := s.err.(*ConnectionError); !ok || e.internal != qFlowControlReceivedTooMuchData ||
		resets != 1 || closed != 2 || !st.readSideClosed || !st.writeSideClosed || st.connectionError != qFlowControlReceivedTooMuchData {
		t.Fatalf("invalid final offset: resets %d, closes %d, stream error %v, err %v", resets, closed, st.connectionError, s.err)
	}
}
