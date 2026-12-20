package core

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

func TestEarlyUndecryptablePacketPTO(t *testing.T) {
	for _, reordered := range []bool{true, false} {
		s := activeTestSession(t)
		s.cryptoStream.state = handshakeStart
		s.sent.handshakeFinished = false
		s.framer.discard(application)
		s.encryptionLevel = initial
		s.cryptoStream.encryptionEstablished = false
		if err := s.installInitialCrypters("abcdefgh"); err != nil {
			t.Fatal(err)
		}
		now := s.start
		s.sent.sendTestPacket(1, initial, now, 1234, []quicFrame{{typ: fCrypto, dataLength: 2, data: []byte{1, 2}}}, false)
		s.setRetransmissionAlarm(now)
		normal := s.retransmissionAlarm
		if normal.Sub(now) != 3*initialRTT {
			t.Fatal("unexpected initial timer", normal.Sub(now))
		}
		s.lastReceivedPacketInfo = receivedPacketInfo{receiptTime: now, now: now}
		if err := s.onUndecryptablePacket([]byte{0xe0}, handshake, false); err != nil {
			t.Fatal(err)
		}
		due := now.Add(alarmGranularity)
		if s.nextAlarm(time.Time{}) != due {
			t.Fatal("did not expedite retransmission", s.nextAlarm(time.Time{}))
		}
		if reordered {
			if err := s.onNewEncryptionKeyAvailable(handshake, s.framer.encrypter[initial]); err != nil {
				t.Fatal(err)
			}
			if err := s.cryptoStream.SetReadSecret(boringLevel(handshake), tlsAES128GCMSHA256, make([]byte, 32)); err != nil {
				t.Fatal(err)
			}

			if err := s.maybeProcessUndecryptablePackets(now); err != nil {
				t.Fatal(err)
			}
			if len(s.undecryptablePackets) != 0 || s.nextAlarm(time.Time{}) != normal {
				t.Fatal("stale first probe", s.nextAlarm(time.Time{}))
			}
			continue
		}
		if err := s.fireAlarms(due, nil, nil); err != nil {
			t.Fatal(err)
		}
		if s.sent.stats.ptoCount != 1 || s.sent.pendingTimerTransmissionCount == 0 {
			t.Fatal("no first probe")
		}
		// A new send consumes the probe credit. The second undecryptable
		// datagram must not advance the timer again.
		s.sent.sendTestPacket(3, initial, due, 1234, []quicFrame{{typ: fPing}}, false)
		s.sent.consecutivePTO = 0
		s.setRetransmissionAlarm(due)
		normal = s.retransmissionAlarm
		if normal.IsZero() || !normal.After(due.Add(alarmGranularity)) {
			t.Fatal("probe timer", normal)
		}
		s.lastReceivedPacketInfo = receivedPacketInfo{receiptTime: due, now: due}
		if err := s.onUndecryptablePacket([]byte{0x40}, application, false); err != nil {
			t.Fatal(err)
		}
		if s.nextAlarm(time.Time{}) != normal {
			t.Fatal("expedited more than the first PTO")
		}
	}
}

func TestConnectionCloseDispatchOrder(t *testing.T) {
	for _, mode := range []string{"send", "silent", "remote", "buffer-busy"} {
		t.Run(mode, func(t *testing.T) {
			s := activeTestSession(t)
			s.writer = new(chromiumPacketWriter)
			if mode == "buffer-busy" {
				s.writer.packet = s.writer.buffer[:1]
			}
			req := newTestStreamRequest()
			if _, err := s.TryCreateStream(&req.StreamRequest); err != base.ERR_IO_PENDING || s.NumPendingStreamRequests() != 1 {
				t.Fatal("request did not enter stream queue", err)
			}
			s.pingManager.alarm = s.start.Add(time.Second)
			s.peerIssuedCIDManager.retireConnectionIDAlarm = s.alarmFactory.createAlarm(s.onRetireConnectionIDAlarm)
			s.peerIssuedCIDManager.retireConnectionIDAlarm.set(s.start.Add(time.Second))
			frame := newConnectionCloseFrame(qInternalError, 0, "first error", 0)
			frame.Remote = mode == "remote"
			s.fail(frame, mode == "silent")
			s.fail(newConnectionCloseFrame(qNoError, 0, "second error", 0), true)
			select {
			case <-req.done:
				t.Fatal("stream request was canceled inside the failing callback")
			default:
			}
			packets := s.closeConnection(s.writer.buffer[:], s.start)
			if (len(packets) == 1) != (mode == "send") || len(packets) > 1 {
				t.Fatal("unexpected number of close datagrams", len(packets))
			}
			if s.writer != nil || !s.pingManager.alarm.IsZero() || s.peerIssuedCIDManager.retireConnectionIDAlarm.isSet() {
				t.Fatal("connection retained writer or alarms")
			}
			select {
			case <-req.done:
				if req.err != frame {
					t.Fatal("lost original failure", req.err)
				}
			default:
				t.Fatal("stream request survived teardown")
			}
		})
	}
}

func TestConnectionReceiveStats(t *testing.T) {
	s := activeTestSession(t)
	stats := s.getStats()
	if stats.firstDecryptedPacket != noPacketNumber || stats.minRTTUS != s.sent.rtt.initial.Microseconds() ||
		stats.srttUS != s.sent.rtt.initial.Microseconds() || stats.egressMTU != uint64(s.maxPacketLength()) {
		t.Fatalf("before first packet: %+v", stats)
	}
	packet := peerPacket(t, s, 5,
		quicFrame{typ: fDataBlocked, offset: 1},
		quicFrame{typ: fPathResponse, data: []byte("12345678")})
	for i := 0; i < 2; i++ {
		if err := s.processUDPPacket(packet, s.start, s.start); err != nil {
			t.Fatal(err)
		}
	}
	stats = s.getStats()
	if stats.firstDecryptedPacket != 5 || stats.packetsReceived != 2 || stats.packetsProcessed != 2 ||
		stats.packetsDropped != 1 || stats.bytesReceived != uint64(2*len(packet)) ||
		stats.blockedFramesReceived != 1 || stats.numPathResponseReceived != 1 || stats.ingressMTU != uint64(len(packet)) {
		t.Fatalf("duplicate packet: %+v", stats)
	}
	if s.onUnauthenticatedPublicHeader(&packetHeader{form: ietfShortHeaderPacket, destinationConnectionID: "unissued"}) ||
		stats.packetsDropped != 2 {
		t.Fatal("invalid client CID")
	}
}

func TestAckPostProcessingWithQueuedAck(t *testing.T) {
	s := activeTestSession(t)
	s.lastReceivedPacketInfo.decryptedLevel = application
	s.creator.packet.hasAck = true
	if err := s.postProcessAfterAckFrame(false); err != nil {
		t.Fatal("packet builder still owns its ACK", err)
	}
	s.creator.packet.hasAck = false
	if e, ok := s.postProcessAfterAckFrame(false).(*ConnectionError); !ok || e.internal != qProtocolViolation {
		t.Fatal("missing opportunistic ACK check", e)
	}
}

func TestRetryUndecryptablePacket(t *testing.T) {
	for _, arrival := range []bool{false, true} {
		s := activeTestSession(t)
		s.cryptoStream.state = handshakeStart
		wire := peerPacket(t, s, 8, quicFrame{typ: fPing}, quicFrame{typ: fPadding, value: 2})
		decrypter := s.framer.decrypter[application]
		s.framer.decrypter[application] = nil
		s.encryptionLevel = initial
		receipt := s.start
		if err := s.processUDPPacket(wire, receipt, receipt); err != nil || len(s.undecryptablePackets) != 1 {
			t.Fatal("missing packet before key installation", err)
		}
		// The caller can reuse the receive buffer while the packet waits.
		stats := s.getStats()
		if stats.bytesReceived != uint64(len(wire)) || stats.packetsReceived != 1 || stats.packetsProcessed != 0 ||
			stats.undecryptablePacketsReceivedBeforeHandshakeComplete != 1 || stats.ingressMTU != 0 {
			t.Fatalf("undecryptable packet stats: %+v", stats)
		}
		wire[0] ^= 0xff
		s.installDecrypter(application, decrypter)
		now := s.processUndecryptablePacketsAlarm
		if now.IsZero() {
			t.Fatal("missing decrypter alarm")
		}
		if arrival {
			// An initial-level connection cannot retry yet. The next successfully
			// processed datagram must drain the queue even without another alarm.
			if err := s.fireAlarms(now, nil, nil); err != nil || len(s.undecryptablePackets) != 1 || !s.processUndecryptablePacketsAlarm.IsZero() {
				t.Fatal("early alarm consumed pending packet", err)
			}
			s.encryptionLevel = application
			next := peerPacket(t, s, 7, quicFrame{typ: fPing}, quicFrame{typ: fPadding, value: 2})
			if err := s.processUDPPacket(next, now, now); err != nil {
				t.Fatal(err)
			}
		} else {
			s.encryptionLevel = application
			if err := s.fireAlarms(now, nil, nil); err != nil {
				t.Fatal(err)
			}
		}
		m := &s.received.receivedPacketManagers[applicationData]
		if !s.processUndecryptablePacketsAlarm.IsZero() || len(s.undecryptablePackets) != 0 || m.frame.largestAcked != 8 || m.timeLargestObserved != receipt || arrival && m.isAwaitingPacket(7) {
			t.Fatal("bad replay state", arrival, m.frame.largestAcked, m.timeLargestObserved)
		}
		stats = s.getStats()
		if stats.packetsProcessed != stats.packetsReceived || stats.ingressMTU != uint64(len(wire)) {
			t.Fatalf("replayed packet stats: %+v", stats)
		}
	}
}

func TestStopSendingOnZombie(t *testing.T) {
	s := activeTestSession(t)
	s.onMaxStreamsFrame(quicFrame{typ: fMaxStreamsBidirectional, streamCount: 1})
	st, err := s.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.onStreamFrame(quicFrame{typ: fStream, fin: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal(err)
	}
	if err := st.WriteOrBufferData([]byte("reply"), true); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := s.quicConnection.onCanWrite(make([]byte, maxOutgoingPacketSize), now); err != nil {
		t.Fatal(err)
	}
	if !st.isZombie() || !st.isWaitingForAcks() {
		t.Fatal("no outstanding FIN")
	}
	stop := quicFrame{typ: fStopSending, id: st.id, value: 0x10c}
	if err := s.processFrame(application, stop, now); err != nil {
		t.Fatal(err)
	}
	if !st.rstSent || st.isWaitingForAcks() || len(s.streamMap) != 0 {
		t.Fatal("zombie retained after STOP_SENDING")
	}
	f, ok := s.controlFrameManager.nextFrame()
	if !ok || f.typ != fRSTStream || f.value != stop.value || f.offset != 5 {
		t.Fatalf("bad reset %#v", f)
	}
	if err := s.processFrame(application, stop, now); err != nil || s.controlFrameManager.controlFrames.Size() != 1 {
		t.Fatal("duplicate STOP_SENDING", err)
	}
	if err := s.onAckFrame(application, 1, &ackFrame{largestAcked: 1, packets: packetNumberQueue{{1, 2}}}, now.Add(time.Second), now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidStreamControlFrame(t *testing.T) {
	s := activeTestSession(t)
	now := time.Now()
	for _, tt := range []struct {
		typ    uint64
		id     uint32
		code   quicErrorCode
		detail string
	}{
		{fStopSending, maxQuicStreamID, qInvalidStreamID, "Received STOP_SENDING for an invalid stream"},
		{fStream, maxQuicStreamID, qInvalidStreamID, "Received data for an invalid stream"},
		{fRSTStream, maxQuicStreamID, qInvalidStreamID, "Received data for an invalid stream"},
		{fStopSending, 3, qInvalidStreamID, "Received STOP_SENDING for a read-only stream"},
		{fRSTStream, 2, qInvalidStreamID, "Received RESET_STREAM for a write-only stream"},
		{fMaxStreamData, 3, qWindowUpdateReceivedOnReadUnidirectionalStream, "WindowUpdateFrame received on READ_UNIDIRECTIONAL stream."},
	} {
		err := s.processFrame(application, quicFrame{typ: tt.typ, id: tt.id}, now)
		var e *ConnectionError
		if !errors.As(err, &e) || e.internal != tt.code || e.Reason != tt.detail || len(s.streamMap) != 0 {
			t.Fatalf("frame %#v got %v", tt, err)
		}
	}
	if err := s.processFrame(application, quicFrame{typ: fMaxStreamData, id: maxQuicStreamID, offset: 16 << 20}, now); err != nil || s.flowController.sendWindowOffset != 16<<20 {
		t.Fatal("connection window", err)
	}
}

// Pending streams enter through QuicSession just as they do on HTTP/3.
// The test decoder deliberately leaves application bytes in the sequencer.
type pendingStreamVisitor struct {
	bundleApplication
	stream     *Stream
	streamType uint64
	calls      int
}

func (v *pendingStreamVisitor) ProcessReadUnidirectionalPendingStream(typ uint64, stream *Stream) (func() error, error) {
	v.stream, v.streamType = stream, typ
	switch typ {
	case 0, 2, 3:
		return func() error { v.calls++; return nil }, nil
	}
	return nil, nil
}

func (s *Session) receiveTestFrames(t *testing.T, number uint64, frames ...quicFrame) error {
	t.Helper()
	packet := peerPacket(t, s, number, frames...)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.processUDPPacket(packet, s.start, s.start)
}

type datagramApplication struct {
	ClientApplication
	session  *Session
	received []string
}

func (a *datagramApplication) OnDatagramReceived(data []byte) error {
	if !a.session.mu.TryLock() {
		return errors.New("application callback holds the transport lock")
	}
	defer a.session.mu.Unlock()
	if !a.session.shouldLastPacketInstigateAcks {
		return errors.New("datagram delivered before ACK scheduling")
	}
	a.received = append(a.received, string(data))
	if string(data) == "stop" {
		return NewConnectionError(uint32(qHTTPFrameError), "stop")
	}
	return nil
}

func TestDatagramDelivery(t *testing.T) {
	s := activeTestSession(t)
	frame := func(payload string) quicFrame {
		return quicFrame{typ: fExtensionDatagramV99, data: []byte(payload)}
	}
	if err := s.receiveTestFrames(t, 1, frame("no application")); err != nil {
		t.Fatal(err)
	}
	app := &datagramApplication{session: s}
	s.application = app
	if err := s.receiveTestFrames(t, 2, frame("first"), frame("last")); err != nil {
		t.Fatal(err)
	}
	err := s.receiveTestFrames(t, 3, frame("stop"), frame("unreachable"))
	var ce *ConnectionError
	if !errors.As(err, &ce) || ce.internal != qHTTPFrameError || !ce.Application || ce.Code != 0x106 {
		t.Fatalf("datagram close = %v", err)
	}
	if got := app.received; len(got) != 3 || got[0] != "first" || got[1] != "last" || got[2] != "stop" {
		t.Fatalf("received datagrams %q", got)
	}
}

func TestPendingStreamActivity(t *testing.T) {
	s := activeTestSession(t)
	s.application = &pendingStreamVisitor{}
	if err := s.receiveTestFrames(t, 1, quicFrame{typ: fStream, id: 3, dataLength: 1, data: []byte{0x40}}); err != nil {
		t.Fatal(err)
	}
	now := s.start
	if s.pingManager.alarm != now.Add(pingTimeout) {
		t.Fatal("no ping for pending stream")
	}
	if err := s.receiveTestFrames(t, 2, quicFrame{typ: fStream, id: 3, offset: 1, dataLength: 1, data: []byte{0}}); err != nil {
		t.Fatal(err)
	}
	if !s.pingManager.alarm.IsZero() {
		t.Fatal("ping for static stream")
	}
	stream := s.createStream(0)
	if !s.shouldKeepConnectionAlive() {
		t.Fatal("inactive bidirectional stream")
	}
	stream.finSent, stream.finReceived = true, true
	s.streamDraining(stream)
	if s.getNumActiveStreams() != 0 || !s.shouldKeepConnectionAlive() {
		t.Fatal("outgoing draining stream must keep the client session alive")
	}
	s.NotifySessionGoingAway()
	if !s.shouldKeepConnectionAlive() {
		t.Fatal("GOAWAY stopped keep-alive before the outgoing stream closed")
	}
	stream.closeWriteSide()
	stream.closeReadSide()
	if s.numOutgoingDrainingStreams != 0 || s.shouldKeepConnectionAlive() {
		t.Fatal("closed stream kept the session alive")
	}
}

func TestClosePacketWithAck(t *testing.T) {
	for _, l := range []encryptionLevel{earlyData, application} {
		s := activeTestSession(t)
		if l == earlyData {
			s.framer.encrypter[l] = s.framer.encrypter[application]
			s.framer.decrypter[l] = s.framer.decrypter[application]
			s.framer.discard(application)
		}
		s.received.receivedPacketManagers[applicationData].recordPacketReceived(&packetHeader{packetNumber: 8}, time.Now())
		s.fail(&ConnectionError{Code: 0x103, Application: true, Reason: "test close", internal: qIETFGQUICErrorMissing}, false)
		packets := s.sendConnectionClosePacket(s.err.(*ConnectionError), make([]byte, maxOutgoingPacketSize), s.start)
		if len(packets) != 1 {
			t.Fatal("close datagrams", len(packets))
		}
		d := packets[0]
		k := testPeerFramer(s.framer)
		h, plaintext, next := readPacket(t, k, d)
		if h.getEncryptionLevel() != l || len(next) != 0 {
			t.Fatal("unexpected close level", l)
		}
		r := newReader(plaintext)
		closeReceived, ackReceived := false, false
		err := s.framer.collectIETFFrameData(&r, l, func(f quicFrame) error {
			switch f.typ {
			case fAck:
				ackReceived = largestAcked(f.ack) == 8 && !closeReceived
			case fApplicationClose:
				closeReceived = f.close.Code == 0x103 && f.close.Reason == "test close"
			default:
				t.Errorf("unexpected frame %x", f.typ)
			}
			return nil
		})
		if err != nil || !closeReceived || ackReceived != (l == application) {
			t.Fatal("close packet", err, closeReceived, ackReceived)
		}
	}
}

func TestOpportunisticAckAfterFullPacket(t *testing.T) {
	s := activeTestSession(t)
	m := &s.received.receivedPacketManagers[applicationData]
	m.recordPacketReceived(&packetHeader{packetNumber: 23}, s.start)
	m.ackTimeout = s.start.Add(time.Millisecond)
	writer := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = writer
	f := s.scopedPacketFlusher(writer.buffer[:], s.start)
	p := f.packetAtLevel(application)
	if p == nil || !p.addFrame(quicFrame{typ: fPadding, value: ^uint64(0)}, notRetransmission) || p.bytesFree() != 0 {
		t.Fatal("expected full packet before opportunistic ACK")
	}
	s.quicConnection.maybeBundleOpportunistically(p, notRetransmission, s.start)
	if !p.hasAck || !m.ackTimeout.IsZero() || m.updated || m.lastSentLargestAcked != 23 {
		t.Fatal("full packet did not flush before the ACK retry")
	}
	if err := f.submit(writer); err != nil || len(writer.pending) != 1 || s.bufferedPackets.Size() != 1 {
		t.Fatal("full packet", err)
	}
	wire := <-writer.pending
	if _, frames := readApplicationFrames(t, s, wire); len(frames) != 1 || frames[0].typ != fPadding {
		t.Fatal("unexpected first packet", frames)
	}
	if err := writer.onWriteComplete(datagramWrite{n: len(wire)}); err != nil {
		t.Fatal(err)
	}
	if err := s.writeIfNotBlocked(writer, writer.buffer[:], s.start); err != nil || len(writer.pending) != 1 {
		t.Fatal("second packet", err)
	}
	_, frames := readApplicationFrames(t, s, <-writer.pending)
	if len(frames) != 1 || frames[0].typ != fAck || largestAcked(frames[0].ack) != 23 || !m.ackTimeout.IsZero() || m.updated {
		t.Fatal("missing deferred ACK", frames)
	}
}

func TestOpportunisticAckDeferredAtProbeLimit(t *testing.T) {
	s := activeTestSession(t)
	writer := &chromiumPacketWriter{packet: []byte("pending"), pending: make(chan []byte, 1)}
	s.writer = writer
	s.sent.pendingTimerTransmissionCount = 1
	m := &s.received.receivedPacketManagers[applicationData]
	m.recordPacketReceived(&packetHeader{packetNumber: 23}, s.start)
	deadline := s.start.Add(time.Millisecond)
	m.ackTimeout, s.ackAlarm = deadline, deadline

	// The probe can bypass a blocked writer once. Flushing the full
	// packet spends that allowance before the ACK can start a new one.
	f := s.scopedPacketFlusher(writer.buffer[:], s.start)
	p := f.packetAtLevel(application)
	if p == nil || !p.addFrame(quicFrame{typ: fPadding, value: ^uint64(0)}, notRetransmission) {
		t.Fatal("missing full packet")
	}
	s.quicConnection.maybeBundleOpportunistically(p, notRetransmission, s.start)
	if err := f.submit(writer); err != nil {
		t.Fatal(err)
	}
	if !m.updated || m.ackTimeout != deadline || m.lastSentLargestAcked != noPacketNumber || s.ackAlarm != deadline ||
		s.sent.pendingTimerTransmissionCount != 0 || len(writer.pending) != 0 || s.bufferedPackets.Size() != 1 || string(writer.packet) != "pending" {
		t.Fatal("ACK or blocked packet lost", m.updated, m.ackTimeout, m.lastSentLargestAcked, s.ackAlarm, s.bufferedPackets.Size())
	}
	if err := writer.onWriteComplete(datagramWrite{n: len(writer.packet)}); err != nil {
		t.Fatal(err)
	}
	if err := s.writeIfNotBlocked(writer, writer.buffer[:], s.start); err != nil || len(writer.pending) != 1 {
		t.Fatal("expected queued probe", err)
	}
	wire := <-writer.pending
	if _, frames := readApplicationFrames(t, s, wire); len(frames) != 1 || frames[0].typ != fPadding {
		t.Fatal("unexpected probe", frames)
	}
	if err := writer.onWriteComplete(datagramWrite{n: len(wire)}); err != nil {
		t.Fatal(err)
	}
	if err := s.fireAlarms(deadline, writer, writer.buffer[:]); err != nil || len(writer.pending) != 1 {
		t.Fatal("expected deferred ACK", err)
	}
	_, frames := readApplicationFrames(t, s, <-writer.pending)
	if len(frames) != 1 || frames[0].typ != fAck || largestAcked(frames[0].ack) != 23 || m.updated || !s.ackAlarm.IsZero() {
		t.Fatal("missing deferred ACK", frames)
	}
}

func TestCloseAckAfterFullPacket(t *testing.T) {
	s := activeTestSession(t)
	s.writer = &chromiumPacketWriter{}
	s.received.receivedPacketManagers[applicationData].recordPacketReceived(&packetHeader{packetNumber: 17}, s.start)
	f := s.scopedPacketFlusher(s.writer.buffer[:], s.start)
	p := f.packetAtLevel(application)
	if p == nil || !p.addFrame(quicFrame{typ: fPadding, value: ^uint64(0)}, notRetransmission) || p.bytesFree() != 0 {
		t.Fatal("expected a full packet before close")
	}
	f.prepareForConnectionClose()
	e := newConnectionCloseFrame(qInternalError, 0, "closing", 0)
	s.fail(e, false)
	packets := s.sendConnectionClosePacket(e, s.writer.buffer[:], s.start)
	if len(packets) != 2 {
		t.Fatal("close datagrams", len(packets))
	}
	_, full := readApplicationFrames(t, s, packets[0])
	_, last := readApplicationFrames(t, s, packets[1])
	if len(full) != 1 || full[0].typ != fPadding || len(last) != 2 || last[0].typ != fAck || largestAcked(last[0].ack) != 17 || last[1].typ != fConnectionClose {
		t.Fatal("missing ACK after flushing full packet", full, last)
	}
}

func TestClosingFlightAcrossEncryptionLevels(t *testing.T) {
	for _, applicationError := range []bool{false, true} {
		s := activeTestSession(t)
		s.cryptoStream.state = handshakeComplete
		s.sent.handshakeFinished = false
		for level := initial; level < application; level++ {
			s.framer.encrypter[level] = s.framer.encrypter[application]
			s.framer.decrypter[level] = s.framer.decrypter[application]
		}
		for space := initialData; space <= applicationData; space++ {
			// Reserve a whole packet for the largest application-space ACK.
			ranges := [spaceCount]uint64{32, 96, maxAckRanges}
			for i := maxAckRanges - ranges[space] + 1; i <= maxAckRanges; i++ {
				s.received.receivedPacketManagers[space].recordPacketReceived(&packetHeader{packetNumber: i << 20}, s.start)
			}
		}
		e := newConnectionCloseFrame(qInternalError, 0, string(bytes.Repeat([]byte("x"), maxErrorStringLength)), 0)
		if applicationError {
			e = &ConnectionError{Code: 0x103, Application: true, Reason: "application detail", internal: qIETFGQUICErrorMissing}
		}
		s.fail(e, false)
		s.bufferedPackets.PushBack([]byte("obsolete"))
		datagrams := s.sendConnectionClosePacket(e, make([]byte, maxOutgoingPacketSize), s.start)
		if len(datagrams) < 2 || !s.bufferedPackets.Empty() || s.coalescedPacket.length != 0 || s.creator.hasPendingFrames() {
			t.Fatal("incomplete close flight", len(datagrams))
		}
		k := testPeerFramer(s.framer)
		var acks, closes [levelCount]int
		var prior encryptionLevel
		var pn uint64
		for _, wire := range datagrams {
			for len(wire) != 0 {
				h, plain, rest := readPacket(t, k, wire)
				wire = rest
				l := h.getEncryptionLevel()
				if l < prior || h.packetNumber <= pn {
					t.Fatal("close order", prior, l, pn, h.packetNumber)
				}
				prior, pn = l, h.packetNumber
				r := newReader(plain)
				err := s.framer.collectIETFFrameData(&r, l, func(f quicFrame) error {
					switch f.typ {
					case fPadding:
					case fAck:
						if l == earlyData || closes[l] != 0 || largestAcked(f.ack) != maxAckRanges<<20 {
							t.Fatal("unexpected closing ACK", l)
						}
						acks[l]++
					case fConnectionClose, fApplicationClose:
						closes[l]++
						if applicationError && (l == initial || l == handshake) {
							if f.typ != fConnectionClose || f.close.Code != 0xc || f.close.Reason != "" {
								t.Fatal("revealed application error", l, f.close)
							}
						} else if f.close.Application != applicationError || f.close.Code != e.Code {
							t.Fatal("wrong close", l, f.close)
						}
					default:
						t.Fatal("unexpected frame", f.typ)
					}
					return nil
				})
				if err != nil {
					t.Fatal("closing data", l, err)
				}
			}
		}
		if acks != [levelCount]int{1, 1, 0, 1} || closes != [levelCount]int{1, 1, 1, 1} {
			t.Fatalf("ack=%v close=%v", acks, closes)
		}
	}
}

func TestCloseAfterFullAck(t *testing.T) {
	s := activeTestSession(t)
	for i := uint64(1); i <= maxAckRanges; i++ {
		s.received.receivedPacketManagers[applicationData].recordPacketReceived(&packetHeader{packetNumber: i << 20}, s.start)
	}
	e := newConnectionCloseFrame(qInternalError, 0, string(make([]byte, maxErrorStringLength)), 0)
	s.fail(e, false)
	packets := s.sendConnectionClosePacket(e, make([]byte, maxOutgoingPacketSize), s.start)
	if len(packets) != 2 {
		t.Fatal("close datagrams", len(packets))
	}
	if s.packetsSent != 2 || s.bytesSent != uint64(len(packets[0])+len(packets[1])) {
		t.Fatal("missing terminal packet accounting", s.packetsSent, s.bytesSent)
	}
	peer := testPeerFramer(s.framer)
	for i, typ := range []uint64{fAck, fConnectionClose} {
		h, plaintext, next := readPacket(t, peer, packets[i])
		r := newReader(plaintext)
		n := 0
		err := s.framer.collectIETFFrameData(&r, application, func(f quicFrame) error {
			n++
			if f.typ != typ || typ == fAck && largestAcked(f.ack) != maxAckRanges<<20 || typ == fConnectionClose && f.close.Code != e.Code {
				t.Fatalf("datagram %d: unexpected frame %#v", i, f)
			}
			return nil
		})
		if err != nil || h.getEncryptionLevel() != application || len(next) != 0 || n != 1 {
			t.Fatal("close packet", i, n, err)
		}
	}
}

func TestCoalescedPacketQueue(t *testing.T) {
	s := activeTestSession(t)
	// Two handshake packets without a decrypter followed by valid 1-RTT.
	// Only the next header is inspected before the first decryption attempt.
	first := unhex(t, "e00000000100000100")
	last := peerPacket(t, s, 19, quicFrame{typ: fPing}, quicFrame{typ: fPadding, value: 2})
	full := bytes.Join([][]byte{first, first, last}, nil)
	s.lastReceivedPacketInfo.length = uint64(len(full))
	if ok, err := s.framer.processPacket(full); ok || err != nil || s.framer.errorCode != qDecryptionFailure {
		t.Fatal("missing key", ok, err)
	}
	q := &s.receivedCoalescedPackets
	if q.Size() != 1 || s.numCoalescedPacketsReceived != 1 || s.numCoalescedPacketsProcessed != 0 || !bytes.Equal(*q.Front(), full[len(first):]) {
		t.Fatal("tail was not queued during header processing")
	}
	for i := range full {
		full[i] = 0
	}
	if ok, err := s.maybeProcessCoalescedPackets(s.start); !ok || err != nil {
		t.Fatal("coalesced packet processing", ok, err)
	}
	if !q.Empty() || s.numCoalescedPacketsReceived != 2 || s.numCoalescedPacketsProcessed != 1 ||
		s.lastReceivedPacketInfo.packetNumber != 19 || s.lastReceivedPacketInfo.length != uint64(len(full)) {
		t.Fatal("unexpected queue or metadata", q.Size(), s.numCoalescedPacketsReceived, s.numCoalescedPacketsProcessed, s.lastReceivedPacketInfo)
	}
	// A malformed or differently addressed tail is ignored.
	for _, tail := range [][]byte{{0}, unhex(t, "e00000000101ff000100")} {
		if ok, err := s.framer.processPacket(append(bytes.Clone(first), tail...)); ok || err != nil || !q.Empty() || s.numCoalescedPacketsReceived != 2 {
			t.Fatal("invalid coalesced header was queued", ok, err)
		}
	}
}

func TestFlushBeforeQueuedReceive(t *testing.T) {
	for _, mode := range []string{"coalesced", "undecryptable"} {
		t.Run(mode, func(t *testing.T) {
			s := activeTestSession(t)
			now := s.start
			packet := peerPacket(t, s, 2, quicFrame{typ: fPing}, quicFrame{typ: fPadding, value: 2})
			f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), now)
			defer f.clear()
			p := f.packetAtLevel(application)
			if p == nil || !p.addFrame(quicFrame{typ: fPing}, notRetransmission) {
				t.Fatal("missing pending frame")
			}
			if mode == "coalesced" {
				s.onCoalescedPacket(packet)
				packet[0] = 0 // the UDP reader is free to reuse the original datagram
				processed, err := s.maybeProcessCoalescedPackets(now)
				if err != nil || !processed || s.numCoalescedPacketsReceived != 1 || s.numCoalescedPacketsProcessed != 1 || !s.receivedCoalescedPackets.Empty() {
					t.Fatal("coalesced packet", processed, err)
				}
			} else {
				s.queueUndecryptablePacket(packet, application)
				if err := s.maybeProcessUndecryptablePackets(now); err != nil || len(s.undecryptablePackets) != 0 || s.packetsProcessed != 1 {
					t.Fatal("previously undecryptable packet", err)
				}
			}
			if s.creator.hasPendingFrames() || s.packetsSent != 1 {
				t.Fatal("did not serialize the previous packet before the next receive", s.packetsSent)
			}
		})
	}
}

func TestACKCancelsPTOWhileWriterBusy(t *testing.T) {
	s := activeTestSession(t)
	now := s.start
	s.sent.sendTestPacket(1, application, now, 100, []quicFrame{{typ: fPing}}, false)
	s.creator.packetNumber = 1
	s.setRetransmissionAlarm(now)
	if s.retransmissionAlarm.IsZero() {
		t.Fatal("PTO not armed")
	}
	writer := &chromiumPacketWriter{packet: []byte("pending")}
	s.writer = writer
	ack := &ackFrame{largestAcked: 1, packets: packetNumberQueue{{1, 2}}}
	pkt := peerPacket(t, s, 1, quicFrame{typ: fAck, ack: ack})
	now = now.Add(20 * time.Millisecond)
	if err := s.processUDPPacket(pkt, now, now); err != nil {
		t.Fatal(err)
	}
	if s.pendingRetransmissionAlarm || !s.retransmissionAlarm.IsZero() || s.sent.unacked.hasInFlightPackets() || string(writer.packet) != "pending" {
		t.Fatal("stale alarm after final ACK", s.pendingRetransmissionAlarm, s.retransmissionAlarm)
	}
}

func TestPathResponsePrecedesDueACK(t *testing.T) {
	s := activeTestSession(t)
	writer := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = writer
	now := s.start
	first := peerPacket(t, s, 1, quicFrame{typ: fPing}, quicFrame{typ: fPadding, value: 2})
	if err := s.processUDPPacket(first, now, now); err != nil {
		t.Fatal(err)
	}
	if !s.ackAlarm.After(now) || s.ackAlarm != s.received.getEarliestAckTimeout() || writer.isWriteBlocked() {
		t.Fatal("missing delayed ACK", s.ackAlarm, s.received.getEarliestAckTimeout())
	}
	// OnPathChallengeFrame adds the first response while processing
	// the packet. The flusher appends the now-due ACK to that response.
	second := peerPacket(t, s, 2, quicFrame{typ: fPathChallenge, data: []byte("abcdefgh")},
		quicFrame{typ: fPathChallenge, data: []byte("12345678")})
	if err := s.processUDPPacket(second, now, now); err != nil {
		t.Fatal(err)
	}
	if !s.ackAlarm.IsZero() || !s.received.getEarliestAckTimeout().IsZero() || len(writer.pending) != 1 || !s.bufferedPackets.Empty() {
		t.Fatal("expected one response with a bundled ACK")
	}
	_, frames := readApplicationFrames(t, s, <-writer.pending)
	if len(frames) != 3 || frames[0].typ != fPadding || frames[1].typ != fPathResponse || string(frames[1].data) != "abcdefgh" ||
		frames[2].typ != fAck || largestAcked(frames[2].ack) != 2 {
		t.Fatal("unexpected response", frames)
	}
}

func TestResponseWriterOwnsPendingDatagram(t *testing.T) {
	s := activeTestSession(t)
	writer := &chromiumPacketWriter{pending: make(chan []byte, 2)}
	s.writer = writer
	now := s.start
	deliver := func(pn uint64, data string) {
		t.Helper()
		pkt := peerPacket(t, s, pn, quicFrame{typ: fPathChallenge, data: []byte(data)})
		if err := s.processUDPPacket(pkt, now, now); err != nil {
			t.Fatal(err)
		}
		if s.creator.flusherAttached || s.pendingRetransmissionAlarm {
			t.Fatal("response flusher not released")
		}
	}
	deliver(1, "12345678")
	if !writer.isWriteBlocked() || len(writer.pending) != 1 || !s.bufferedPackets.Empty() {
		t.Fatal("missing first response")
	}
	sent := <-writer.pending
	saved := bytes.Clone(sent)
	deliver(2, "abcdefgh")
	if len(writer.pending) != 0 || !s.bufferedPackets.Empty() || !bytes.Equal(sent, saved) {
		t.Fatal("second receive overwrote outstanding datagram")
	}
	if err := writer.onWriteComplete(datagramWrite{n: len(sent)}); err != nil {
		t.Fatal(err)
	}
	if err := s.writeIfNotBlocked(writer, writer.buffer[:], now); err != nil {
		t.Fatal(err)
	}
	if len(writer.pending) != 1 || !s.bufferedPackets.Empty() {
		t.Fatal("expected an ACK after releasing the writer")
	}
	// AddPaddedFrameWithRetry cannot start a packet on the blocked path.
	// The second challenge still elicits an ACK, but no delayed response.
	_, frames := readApplicationFrames(t, s, <-writer.pending)
	if len(frames) != 1 || frames[0].typ != fAck || largestAcked(frames[0].ack) != 2 {
		t.Fatalf("unexpected frames after writer release: %+v", frames)
	}
}

func TestCanWriteAndOrder(t *testing.T) {
	s := activeTestSession(t)
	s.sendAlarm = s.start.Add(time.Second)
	if s.canWrite(hasRetransmittableData, s.start) || !s.canWrite(noRetransmittableData, s.start) {
		t.Fatal("pacing should not block an ACK-only packet")
	}
	s.sent.pendingTimerTransmissionCount++
	if !s.canWrite(hasRetransmittableData, s.start) {
		t.Fatal("paced PTO")
	}
	s.framer.isProcessingPacket = true
	s.framer.encrypter[initial] = s.framer.encrypter[application]
	if s.canWrite(noRetransmittableData, s.start) {
		t.Fatal("wrote while processing Initial")
	}
	s.sent.unacked.largestSent = 9
	old := packetBuilder{serializedPacket: serializedPacket{packetNumber: 8}}
	if e, ok := s.writePacket(&old, s.start).(*ConnectionError); !ok || e.internal != qInternalError || e.Reason != "Packet written out of order." {
		t.Fatal("out-of-order write", e)
	}
}

func TestSerializedPacketFate(t *testing.T) {
	s := activeTestSession(t)
	c := &s.coalescedPacket
	c.limit = uint16(s.maxPacketLength())
	if s.getSerializedPacketFate(initial) != discardPacket {
		t.Fatal("stale Initial in 1-RTT mode")
	}
	s.cryptoStream.state = handshakeComplete
	// The visitor and the sent packet manager update in distinct callbacks.
	if !s.isHandshakeComplete() || s.isHandshakeConfirmed() || s.shouldDetectPathDegrading() || s.shouldDetectBlackhole() {
		t.Fatal("connection used the packet manager's confirmation state")
	}
	if s.getSerializedPacketFate(application) != coalescePacket {
		t.Fatal("handshake not confirmed")
	}
	s.sent.handshakeFinished = false
	s.cryptoStream.state = handshakeConfirmed
	if !s.shouldDetectPathDegrading() || !s.shouldDetectBlackhole() {
		t.Fatal("confirmation did not reach the path detectors")
	}
	c.length = 8
	if s.getSerializedPacketFate(application) != coalescePacket {
		t.Fatal("overtook a coalesced packet")
	}
	c.length = 0
	if s.getSerializedPacketFate(application) != sendToWriter {
		t.Fatal("empty coalescer after confirmation")
	}
	s.bufferedPackets.PushBack([]byte("older"))
	if s.getSerializedPacketFate(application) != bufferPacket {
		t.Fatal("overtook a buffered packet")
	}
	s.bufferedPackets.PopFront()
	s.err = net.ErrClosed
	if s.getSerializedPacketFate(application) != discardPacket {
		t.Fatal("sent after close")
	}
}

func TestSendControlFrameImmediatelyFlushesPing(t *testing.T) {
	s := activeTestSession(t)
	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.start)
	p := f.packetAtLevel(application)
	if p == nil || !s.sendControlFrame(p, quicFrame{typ: fPing}) {
		t.Fatal("PING rejected")
	}
	if s.creator.hasPendingFrames() || s.sent.stats.pingFramesSent != 1 || f.coalesced.direct == nil {
		t.Fatal("PING was not serialized in SendControlFrame")
	}
	wire, err := f.flush()
	if err != nil || len(wire) == 0 {
		t.Fatal("PING datagram", err)
	}
}

func TestProbeRetransmission(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	st.sendBuffer.saveStreamData([]byte("abcdefghi"))
	st.sendBuffer.onStreamDataConsumed(9)
	st.finSent, st.finOutstanding = true, true
	if _, ok := st.sendBuffer.onStreamDataAcked(3, 3); !ok {
		t.Fatal("ACK")
	}
	s.controlFrameManager.writeOrBufferWindowUpdate(invalidStreamID, 16<<20)
	control, ok := s.controlFrameManager.nextFrame()
	if !ok {
		t.Fatal("control")
	}
	s.controlFrameManager.onControlFrameSent(control)
	frames := []quicFrame{
		{typ: fStream, id: 0, dataLength: 9, data: []byte("abcdefghi"), fin: true},
		control,
		{typ: fPing}, // no control frame ID
	}
	now := s.start
	s.sent.sendTestPacket(1, application, now, 100, frames, false)
	s.creator.packetNumber = 1
	s.setRetransmissionAlarm(now)
	now = s.retransmissionAlarm
	writer := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = writer
	if err := s.fireAlarm(retransmissionSlot, now, writer, writer.buffer[:]); err != nil {
		t.Fatal(err)
	}
	if !s.coalescingDone || len(writer.pending) != 1 || s.inProbeTimeOut {
		t.Fatal("post-handshake PTO should go directly to the writer")
	}
	h, frames := readApplicationFrames(t, s, <-writer.pending)
	if h.packetNumber != 3 || len(frames) != 3 {
		t.Fatalf("probe %#v", frames)
	}
	info := s.sent.unacked.getTransmissionInfo(h.packetNumber)
	if info == nil || info.transmissionType != ptoRetransmission || len(info.frames) != 3 || info.frames[2].controlID != control.controlID {
		t.Fatal("missing control frame ID", info)
	}
	a, b, f := frames[0], frames[1], frames[2]

	if a.typ != fStream || a.offset != 0 || a.fin || string(a.data) != "abc" || b.typ != fStream || b.offset != 6 || !b.fin || string(b.data) != "ghi" || f.typ != fMaxData || f.offset != control.offset {
		t.Fatalf("frames %#v", frames)
	}
	if s.controlFrameManager.willingToWrite() || !s.streamsWithPendingRetransmission.empty() || s.sent.unacked.packets.At(0).state != ptoRetransmitted {
		t.Fatal("PTO altered loss queues")
	}
	st.sendBuffer.onStreamDataAcked(0, 9)
	st.finLost = true
	flusher := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), now)
	defer flusher.clear()
	onlyFin := flusher.current
	// The first probe used its transmission token. A second write must
	// wait for its completion even when only the FIN is outstanding.
	if st.retransmitStreamData(&flusher, frameRecord{typ: fStream, length: 9, fin: true}, ptoRetransmission) || len(onlyFin.frames) != 0 || !st.finLost {
		t.Fatal("second probe passed a blocked writer")
	}
	if err := writer.onWriteComplete(datagramWrite{n: len(writer.packet)}); err != nil {
		t.Fatal(err)
	}
	if !st.retransmitStreamData(&flusher, frameRecord{typ: fStream, length: 9, fin: true}, ptoRetransmission) || len(onlyFin.frames) != 1 || !onlyFin.frames[0].fin || onlyFin.frames[0].offset != 9 || onlyFin.frames[0].dataLength != 0 {
		t.Fatal("FIN-only probe", onlyFin)
	}
	if !st.finLost {
		t.Fatal("a FIN-only probe must not consume a pending loss retransmission")
	}
}

func TestCoalescedHandshakeProbe(t *testing.T) {
	s := activeTestSession(t)
	s.sent.handshakeFinished = false
	s.cryptoStream.state = handshakeComplete
	now := s.start
	for _, l := range []encryptionLevel{initial, handshake} {
		s.framer.encrypter[l] = s.framer.encrypter[application]
		b := &s.cryptoStream.substreams[getPacketNumberSpace(l)].sendBuffer
		body := []byte("handshake bytes")
		b.saveStreamData(body)
		b.onStreamDataConsumed(uint64(len(body)))
		s.sent.sendTestPacket(s.creator.nextSendingPacketNumber(), l, now, 1200, []quicFrame{{typ: fCrypto, dataLength: uint16(len(body)), data: body}}, false)
		s.creator.packetNumber = s.creator.nextSendingPacketNumber()
		now = now.Add(time.Millisecond)
	}
	st := s.createStream(0)
	body := make([]byte, 1024)
	st.sendBuffer.saveStreamData(body)
	st.sendBuffer.onStreamDataConsumed(uint64(len(body)))
	s.sent.sendTestPacket(s.creator.nextSendingPacketNumber(), application, now, 1100, []quicFrame{{typ: fStream, id: 0, dataLength: uint16(len(body)), data: body}}, false)
	s.creator.packetNumber = s.creator.nextSendingPacketNumber()
	s.setRetransmissionAlarm(now)
	now = s.retransmissionAlarm
	// The flight above includes a Handshake packet. The first-send
	// notification has already been delivered for this synthetic peer.
	s.handshakePacketSent = true
	s.creator.setMaxPacketLength(450)
	writer := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = writer
	if err := s.fireAlarm(retransmissionSlot, now, writer, writer.buffer[:]); err != nil {
		t.Fatal(err)
	}
	if len(writer.pending) != 1 || s.inProbeTimeOut {
		t.Fatal("missing handshake probe")
	}
	wire := <-writer.pending
	if len(wire) != 450 {
		t.Fatal("partial coalescing", len(wire))
	}
	k := testPeerFramer(s.framer)
	for _, l := range []encryptionLevel{initial, handshake, application} {
		k.decrypter[l] = s.framer.encrypter[l]
		h, plain, rest := readPacket(t, k, wire)
		r := newReader(plain)
		var frames []quicFrame
		err := s.framer.collectIETFFrameData(&r, l, func(f quicFrame) error {
			if f.typ != fPadding {
				frames = append(frames, f)
			}
			return nil
		})
		info := s.sent.unacked.getTransmissionInfo(h.packetNumber)
		if err != nil || info == nil || info.transmissionType != ptoRetransmission || h.getEncryptionLevel() != l || len(frames) != 1 || len(frames[0].data) == 0 {
			t.Fatal("missing retransmission", l, frames, err)
		}
		wire = rest
	}

	if len(wire) != 0 {
		t.Fatal("unexpected trailing packet", len(wire))
	}
	if s.sent.unacked.packets.At(0).state != ptoRetransmitted || s.sent.unacked.packets.At(1).state != ptoRetransmitted || s.sent.unacked.packets.At(2).state != outstanding {
		t.Fatal("partially retransmitted packet is no longer outstanding")
	}
}

func TestReducedEarlyDataLimits(t *testing.T) {
	for _, tt := range []struct {
		name     string
		which    int
		limit    uint64
		rejected bool
		code     quicErrorCode
		message  string
	}{
		{"accepted", 0, 2, false, qZeroRTTResumptionLimitReduced, "new bidirectional limit 2 decreases the current limit: 10"},
		{"rejected", 1, 2, true, qZeroRTTRejectionLimitReduced, "Server rejected 0-RTT, aborting because new unidirectional limit 2 decreases the current limit: 10"},
		{"used", 0, 0, true, qZeroRTTUnretransmittable, "Server rejected 0-RTT, aborting because new bidirectional initial stream limit 0 is less than current open streams: 1"},
		{"uni", 3, 100, true, qZeroRTTUnretransmittable, "Server rejected 0-RTT, aborting because new stream max data 100 for stream 2 is less than currently used: 500"},
		{"bidi", 2, 1000, true, qZeroRTTRejectionLimitReduced, "Server rejected 0-RTT, aborting because new stream max data 1000 decreases current limit: 6291456"},
		{"connection", 4, 999, true, qZeroRTTUnretransmittable, "Server rejected 0-RTT. Aborting because the client received session flow control send window: 999, which is below currently used: 1000"},
		{"connection-reduced", 4, 1001, false, qZeroRTTResumptionLimitReduced, "new session max data 1001 decreases current limit: 15728640"},
		{"larger", 4, 16000000, true, qNoError, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := activeTestSession(t)
			s.attemptedZeroRTT = true
			p := newTransportParameters(true)
			p.initialMaxStreamDataBidiRemote.value = 6 << 20
			p.initialMaxStreamDataUni.value = 6 << 20
			p.initialMaxStreamsBidi.value, p.initialMaxStreamsUni.value = 10, 10
			p.initialMaxData.value = 15 << 20
			s.ietfStreamIDManager.bidirectional.outgoingMaxStreams, s.ietfStreamIDManager.unidirectional.outgoingMaxStreams = 10, 10
			for _, m := range []*streamIDManager{&s.ietfStreamIDManager.bidirectional, &s.ietfStreamIDManager.unidirectional} {
				st := s.createStream(m.getNextOutgoingStreamID())
				st.flowController.bytesSent = 500
				s.flowController.bytesSent += 500
			}
			limits := []*integerParameter{&p.initialMaxStreamsBidi, &p.initialMaxStreamsUni, &p.initialMaxStreamDataBidiRemote, &p.initialMaxStreamDataUni, &p.initialMaxData}
			limits[tt.which].value = tt.limit
			if err := s.processTransportParameters(p, true); err != nil {
				t.Fatal(err)
			}
			s.wasZeroRTTRejected = tt.rejected
			err := s.onConfigNegotiated()
			if tt.code == qNoError {
				if err != nil || s.flowController.sendWindowOffset != tt.limit {
					t.Fatal(err, s.flowController.sendWindowOffset)
				}
				return
			}
			var e *ConnectionError
			if !errors.As(err, &e) || e.internal != tt.code || e.Reason != tt.message {
				t.Fatal(err)
			}
		})
	}
}

func TestPendingStreamType(t *testing.T) {
	for _, tt := range []struct {
		prefix []byte
		typ    uint64
		reset  bool
		fail   bool
	}{
		{[]byte{0}, 0, true, true},
		{[]byte{0x40, 2}, 2, true, true},
		{[]byte{0x80, 0, 0, 3}, 3, true, true},
		{[]byte{0xc0, 0, 0, 0, 0, 0, 0, 3}, 3, true, true},
		{[]byte{0x40}, 0, true, false},
		{[]byte{0x80}, 0, false, false},
		{nil, 0, false, false},
	} {
		s := activeTestSession(t)
		v := &pendingStreamVisitor{}
		s.application = v
		frames := []quicFrame{{typ: fStream, id: 3, dataLength: uint16(len(tt.prefix)), data: tt.prefix, fin: !tt.reset}}
		if tt.reset {
			frames = append(frames, quicFrame{typ: fRSTStream, id: 3, offset: uint64(len(tt.prefix)), value: 0x102})
		}
		err := s.receiveTestFrames(t, 1, frames...)
		if !tt.fail {
			if err != nil || s.Err() != nil || v.stream != nil || !s.pendingStreamMap.empty() || len(s.streamMap) != 0 {
				t.Fatalf("incomplete prefix %x, got %v", tt.prefix, err)
			}
			continue
		}
		if v.stream == nil || v.streamType != tt.typ {
			t.Fatalf("prefix %x, got %d %v", tt.prefix, v.streamType, err)
		}
		var ce *ConnectionError
		if !errors.As(err, &ce) || ce.internal != qHTTPClosedCriticalStream {
			t.Fatalf("type %d: %v", tt.typ, err)
		}
	}
}

func TestStaticStreamFINInTypeFrame(t *testing.T) {
	for _, typ := range []byte{0, 2, 3} {
		for _, payload := range [][]byte{nil, {4, 0}} {
			s := activeTestSession(t)
			v := &pendingStreamVisitor{}
			s.application = v
			data := append([]byte{typ}, payload...)
			if err := s.receiveTestFrames(t, 1, quicFrame{typ: fStream, id: 3, fin: true, dataLength: uint16(len(data)), data: data}); err != nil {
				t.Fatalf("type %d with FIN: %v", typ, err)
			}
			st := v.stream
			if st == nil || !st.isStatic || v.calls != 1 || !st.finReceived || !s.pendingStreamMap.empty() || st.sequencer.numBytesConsumed() != 1 {
				t.Fatal("pending FIN was lost or replayed", typ, v.calls)
			}
			if st.pendingDuration%time.Microsecond != 0 || (s.numTotalPendingStreams != 0) != (st.pendingDuration != 0) {
				t.Fatal("pending stream clock", st.pendingDuration, s.numTotalPendingStreams)
			}
			if got := st.GetReadableRegion(); !bytes.Equal(got, payload) {
				t.Fatal("payload", typ, got)
			}
			st.MarkConsumed(uint64(len(payload)))
			if st.readSideClosed || s.streamMap[3] != st || !st.sequencer.isClosed() || s.Err() != nil {
				t.Fatal("consuming final bytes removed the static stream", typ, s.Err())
			}
			err := s.receiveTestFrames(t, 2, quicFrame{typ: fStream, id: 3, offset: uint64(len(data)), fin: true})
			var ce *ConnectionError
			if !errors.As(err, &ce) || ce.internal != qInvalidStreamID || ce.Reason != "Attempt to close a static stream" {
				t.Fatalf("later FIN on type %d: %v", typ, err)
			}
		}
	}
}

func TestSplitStreamType(t *testing.T) {
	s := activeTestSession(t)
	v := &pendingStreamVisitor{}
	s.application = v
	if err := s.receiveTestFrames(t, 1, quicFrame{typ: fStream, id: 3, dataLength: 1, data: []byte{0x40}}); err != nil {
		t.Fatal(err)
	}
	it := s.pendingStreamMap.find(3)
	if it == nil {
		t.Fatal("missing pending stream")
	}
	pending := it.value
	if pending == nil || v.stream != nil || pending.sequencer.numBytesConsumed() != 0 || pending.flowController.bytesConsumed != 0 {
		t.Fatal("consumed partial type")
	}
	pending.creationTime = s.start.Add(-time.Millisecond)
	if err := s.receiveTestFrames(t, 2, quicFrame{typ: fStream, id: 3, offset: 1, dataLength: 3, data: []byte{2, 3, 4}}); err != nil {
		t.Fatal(err)
	}
	st := v.stream
	if st != &pending.Stream || v.streamType != 2 || v.calls != 1 || s.numTotalPendingStreams != 1 || !s.pendingStreamMap.empty() || s.streamMap[3] != st ||
		st.sequencer.numBytesConsumed() != 2 || st.flowController.bytesConsumed != 2 || s.flowController.bytesConsumed != 2 {
		t.Fatal("type", v.streamType, v.calls)
	}
	if st.sequencer.levelTriggered {
		t.Fatal("QPACK receive stream uses edge-triggered notifications")
	}
	b := make([]byte, 4)
	if n, err := st.Read(b); err != nil || n != 2 || b[0] != 3 || b[1] != 4 {
		t.Fatal(n, b, err)
	}
}

func TestUnknownStreamBundlesBeforeNextFrame(t *testing.T) {
	for _, paced := range []bool{false, true} {
		for _, first := range []bool{false, true} {
			s := activeTestSession(t)
			s.application = &pendingStreamVisitor{}
			s.writer = &chromiumPacketWriter{pending: make(chan []byte, 1)}
			if paced {
				s.sendAlarm = s.start.Add(time.Second)
			}
			stream := quicFrame{typ: fStream, id: 3, dataLength: 1, data: []byte{0x21}}
			challenge := quicFrame{typ: fPathChallenge, data: []byte("12345678")}
			recv := []quicFrame{challenge, stream}
			ack, stop, response := 2, 3, 1
			if first {
				recv = []quicFrame{stream, challenge}
				ack, stop, response = 1, 2, 3
			}
			if err := s.receiveTestFrames(t, 1, recv...); err != nil || len(s.writer.pending) != 1 {
				t.Fatal("missing response", err)
			}
			_, frames := readApplicationFrames(t, s, <-s.writer.pending)
			if len(frames) != 4 || frames[0].typ != fPadding ||
				frames[ack].typ != fAck || largestAcked(frames[ack].ack) != 1 ||
				frames[stop].typ != fStopSending || frames[stop].id != 3 || frames[stop].value != 0x103 ||
				frames[response].typ != fPathResponse || !bytes.Equal(frames[response].data, challenge.data) ||
				s.controlFrameManager.hasBufferedFrames() || paced == s.sendAlarm.IsZero() {
				t.Fatalf("paced=%t stream first=%t frames=%+v", paced, first, frames)
			}
		}
	}
}

func TestStopSendingBundlesBeforeNextFrame(t *testing.T) {
	for _, paced := range []bool{false, true} {
		for _, first := range []bool{false, true} {
			s, decoder, st := decoderWriteSession(t)
			if paced {
				s.sendAlarm = s.start.Add(time.Second)
			}
			stop := quicFrame{typ: fStopSending, id: st.id, value: 0x10c}
			challenge := quicFrame{typ: fPathChallenge, data: []byte("12345678")}
			recv := []quicFrame{challenge, stop}
			if first {
				recv[0], recv[1] = stop, challenge
			}
			if err := s.receiveTestFrames(t, 1, recv...); err != nil || len(s.writer.pending) != 1 {
				t.Fatal("missing response", err)
			}
			_, frames := readApplicationFrames(t, s, <-s.writer.pending)
			if len(frames) < 4 || frames[0].typ != fPadding {
				t.Fatalf("paced=%t STOP_SENDING first=%t frames=%+v", paced, first, frames)
			}
			frames = frames[1:]
			response := frames[0]
			if first {
				response = frames[len(frames)-1]
				frames = frames[:len(frames)-1]
			} else {
				frames = frames[1:]
			}
			if response.typ != fPathResponse || !bytes.Equal(response.data, challenge.data) ||
				frames[0].typ != fAck || largestAcked(frames[0].ack) != 1 {
				t.Fatal("incorrect ACK or PATH_RESPONSE order", first, frames)
			}
			// A paced decoder write stays buffered. The reset can still be
			// appended to a packet carrying an ACK.
			if paced {
				if len(frames) != 2 || decoder.bufferedDataBytes() != 2 || s.sendAlarm.IsZero() {
					t.Fatal("lost paced decoder write", frames)
				}
			} else if len(frames) != 3 || frames[1].typ != fStream || frames[1].id != decoder.id || string(frames[1].data) != "\x03\x80" {
				t.Fatal("missing decoder stream before reset", frames)
			}
			reset := frames[len(frames)-1]
			if reset.typ != fRSTStream || reset.id != st.id || reset.value != stop.value || reset.offset != 0 || s.controlFrameManager.hasBufferedFrames() {
				t.Fatal("RESET_STREAM did not follow in this packet", reset)
			}
		}
	}
}

func TestResetStreamBundlesWindowUpdateBeforeNextFrame(t *testing.T) {
	for mask := 0; mask < 16; mask++ {
		first, paced, late := mask&1 != 0, mask&2 != 0, mask&4 != 0
		offset := uint64(mask >> 3)
		s, decoder, st := decoderWriteSession(t)
		s.getNextOutgoingBidirectionalStreamID()
		st.finSent = true
		st.closeWriteSide()
		if paced {
			s.sendAlarm = s.start.Add(time.Second)
		}
		// Keep exactly half the receive window available. A reset with
		// one more byte triggers MAX_DATA, an empty reset does not.
		fc := &s.flowController
		fc.bytesConsumed = fc.receiveWindowSize / 2
		fc.highestReceivedByteOffset = fc.bytesConsumed
		cancelled, notified, bundled := false, false, false
		if late {
			st.closeReadSide()
		} else {
			st.AttachProxyHandle(func() error {
				notified = st.readSideClosed && st.rstReceived
				return nil
			})
		}
		s.application = &bundleApplication{reset: func(stream *Stream) {
			cancelled = stream == st && !st.rstReceived && !st.readSideClosed
		}, write: func() {
			bundled = true
			if cancelled {
				if err := decoder.WriteOrBufferData([]byte{3, 0x40}, false); err != nil {
					t.Fatal(err)
				}
			}
		}}
		reset := quicFrame{typ: fRSTStream, id: st.id, value: 0x10c, offset: offset}
		challenge := quicFrame{typ: fPathChallenge, data: []byte("12345678")}
		recv := []quicFrame{challenge, reset}
		if first {
			recv[0], recv[1] = reset, challenge
		}
		if err := s.receiveTestFrames(t, 1, recv...); err != nil || len(s.writer.pending) != 1 {
			t.Fatal("missing response", mask, err)
		}
		_, frames := readApplicationFrames(t, s, <-s.writer.pending)
		if cancelled == late || notified == late || bundled != (offset != 0) || s.flusher.bundleControl != nil ||
			s.controlFrameManager.hasBufferedFrames() || len(frames) < 2 || frames[0].typ != fPadding {
			t.Fatal("stream reset or control write state", mask, cancelled, notified, bundled, frames)
		}
		frames = frames[1:]
		reply := 0
		if first {
			reply = len(frames) - 1
		}
		if frames[reply].typ != fPathResponse || !bytes.Equal(frames[reply].data, challenge.data) {
			t.Fatal("PATH_RESPONSE out of order", mask, frames)
		}
		frames = append(frames[:reply], frames[reply+1:]...)
		if offset == 0 {
			if len(frames) != 0 {
				t.Fatal("unexpected window update at threshold", mask, frames)
			}
			continue
		}
		if len(frames) < 2 || frames[0].typ != fAck || largestAcked(frames[0].ack) != 1 ||
			frames[len(frames)-1].typ != fMaxData || frames[len(frames)-1].offset != fc.receiveWindowSize+fc.bytesConsumed {
			t.Fatal("missing ACK or MAX_DATA", mask, frames)
		}
		if !late && !paced {
			if len(frames) != 3 || frames[1].typ != fStream || frames[1].id != decoder.id || string(frames[1].data) != "\x03\x40" {
				t.Fatal("missing decoder cancellation before MAX_DATA", mask, frames)
			}
		} else if len(frames) != 2 || !late && decoder.bufferedDataBytes() != 2 {
			t.Fatal("unexpected decoder state", mask, frames)
		}
	}
}

func TestUnknownPendingStream(t *testing.T) {
	for _, fin := range []bool{true, false} {
		s := activeTestSession(t)
		v := &pendingStreamVisitor{}
		s.application = v
		body := quicFrame{typ: fStream, id: 3, dataLength: 1, data: []byte{0x21}, fin: fin}
		if err := s.receiveTestFrames(t, 1, body); err != nil {
			t.Fatal(err)
		}
		if v.streamType != 0x21 || v.stream == nil || v.calls != 0 {
			t.Fatal("type", v.streamType)
		}
		if err := s.receiveTestFrames(t, 2, body); err != nil {
			t.Fatal(err)
		}
		f, ok := s.controlFrameManager.nextFrame()
		if !ok || f.typ != fStopSending || f.id != 3 || f.value != 0x103 || s.controlFrameManager.controlFrames.Size() != 1 {
			t.Fatal("missing STOP_SENDING", f)
		}
		if !fin {
			if !s.pendingStreamMap.contains(3) || len(s.streamMap) != 0 || len(s.locallyClosedStreamsHighestOffset) != 0 {
				t.Fatal("closed pending stream too early")
			}
			if err := s.receiveTestFrames(t, 3, quicFrame{typ: fStream, id: 3, offset: 1, dataLength: 9, data: []byte("discarded"), fin: true}); err != nil {
				t.Fatal(err)
			}
			if v.stream.flowController.bytesConsumed != 10 || s.flowController.bytesConsumed != 10 {
				t.Fatal("window", v.stream.flowController.bytesConsumed, s.flowController.bytesConsumed)
			}
		}
		if !s.pendingStreamMap.empty() || len(s.streamMap) != 0 || len(s.locallyClosedStreamsHighestOffset) != 0 {
			t.Fatal("pending stream retained")
		}
	}
}

func TestNetworkTimeouts(t *testing.T) {
	s := activeTestSession(t)
	s.cryptoStream.state = handshakeStart
	s.silentIdleTimeout = false
	s.setNetworkTimeouts(s.config().maxTimeBeforeCryptoHandshake, s.config().maxIdleTimeBeforeCryptoHandshake)
	s.undecryptablePackets = []undecryptablePacket{{encryptionLevel: handshake, packet: []byte{1, 2}}}
	check := func(now time.Time, code quicErrorCode, silent bool, detail string) {
		t.Helper()
		s.idleNetworkDetector.setAlarm()
		err := s.fireAlarms(now, nil, nil)
		var e *ConnectionError
		if !errors.As(err, &e) || !e.Timeout() || e.Temporary() || s.silent != silent || e.internal != code || e.Reason != detail {
			t.Fatalf("timeout %v silent %v", err, s.silent)
		}
	}
	check(s.start.Add(10*time.Second), qNetworkIdleTimeout, false, "No recent network activity after 10s. Timeout:4s num_undecryptable_packets: 1 {[ENCRYPTION_HANDSHAKE, 2]}")
	s.idleNetworkDetector.onPacketReceived(s.start.Add(7 * time.Second))
	check(s.start.Add(10*time.Second+time.Microsecond), qHandshakeTimeout, false, "Handshake timeout expired after 10000001us. Timeout:10s num_undecryptable_packets: 1 {[ENCRYPTION_HANDSHAKE, 2]}")
	s.cryptoStream.state = handshakeComplete
	s.setNetworkTimeouts(infiniteDuration, s.config().idleNetworkTimeout())
	s.silentIdleTimeout = true
	now := s.idleNetworkDetector.timeOfLastReceivedPacket.Add(29 * time.Second)
	detail := "No recent network activity after 29s. Timeout:29s"
	check(now, qNetworkIdleTimeout, true, detail)
	s.sent.consecutivePTO = 1
	check(now, qNetworkIdleTimeout, false, detail)
	s.sent.consecutivePTO = 0
	st := s.createStream(0)
	st.creationTime = now.Add(-50 * time.Millisecond)
	check(now, qNetworkIdleTimeout, false, detail+", num_active_streams: 1, num_pending_streams: 0, num_outgoing_draining_streams: 0 {0:50ms;0,0,0,0;0,0}")
	s.setPingAlarm(s.idleNetworkDetector.timeOfLastReceivedPacket)
	w := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = w
	s.retransmissionAlarm = s.pingManager.alarm.Add(time.Second)
	if err := s.fireAlarms(s.pingManager.alarm, w, w.buffer[:]); err != nil || len(w.pending) != 0 {
		t.Fatal("keep-alive while retransmitting", err)
	}
	s.retransmissionAlarm = time.Time{}
	s.setPingAlarm(s.idleNetworkDetector.timeOfLastReceivedPacket)
	if err := s.fireAlarms(s.pingManager.alarm, w, w.buffer[:]); err != nil || len(w.pending) != 1 || s.sent.stats.pingFramesSent != 1 {
		t.Fatal("missing keep-alive", err)
	}
}

func TestCoalescedWriteRetryStatus(t *testing.T) {
	// A fully sealed packet larger than the creator's current limit
	// forces both attempts to fail. v154 sets error_code, not status.
	s := activeTestSession(t)
	size := s.maxPacketLength() + 1
	var b packetBuilder
	b.packetNumber, b.packetNumberLength = 1, 1
	b.encryptionLevel, b.fate = application, coalescePacket
	b.encryptedBuffer = make([]byte, size)
	b.hasAckECN = true
	b.transmissionType, b.bytesNotRetransmitted = lossRetransmission, uint64(size+1)
	if err := s.writePacket(&b, s.start); err != nil {
		t.Fatal(err)
	}
	stats := s.sent.stats
	if s.coalescedPacket.length != 0 || !s.bufferedPackets.Empty() || s.writeErrorOccurred ||
		stats.packetsSent != 1 || stats.bytesSent != uint64(size) || stats.numAckFramesSentWithECN != 1 ||
		stats.packetsRetransmitted != 1 || stats.bytesRetransmitted != 0 {
		t.Fatal("incorrect accounting after a second coalescing failure", stats)
	}
}

func TestCoalescedWriteFlushError(t *testing.T) {
	s := activeTestSession(t)
	var b packetBuilder
	b.packetNumber, b.packetNumberLength = 1, 1
	b.encryptionLevel, b.fate = application, coalescePacket
	b.encryptedBuffer = make([]byte, 40)
	if !s.coalescedPacket.maybeCoalescePacket(&b, uint16(s.maxPacketLength())) {
		t.Fatal("initial coalescing failed")
	}
	// A second packet at this level needs a flush. The pending frame
	// makes SerializeCoalescedPacket fail before a retry is possible.
	s.creator.packet.frames = []quicFrame{{typ: fPing}}
	var close *ConnectionError
	if err := s.writePacket(&b, s.start); !errors.As(err, &close) || close.internal != qFailedToSerializePacket || !s.silent {
		t.Fatal("missing serialization error", err)
	}
	if s.sent.stats.packetsSent != 0 || s.sent.stats.bytesSent != 0 || !s.bufferedPackets.Empty() {
		t.Fatal("accounted a failed write")
	}
}

func TestBufferedWriteOwnsCiphertext(t *testing.T) {
	s := activeTestSession(t)
	var b packetBuilder
	b.packetNumber, b.packetNumberLength = 1, 1
	b.encryptionLevel, b.fate = application, sendToWriter
	b.encryptedBuffer = []byte("first")
	if err := s.writePacket(&b, s.start); err != nil {
		t.Fatal(err)
	}
	first := b.encryptedBuffer
	b.packetNumber, b.fate = 2, bufferPacket
	b.encryptedBuffer = []byte("second")
	if err := s.writePacket(&b, s.start); err != nil {
		t.Fatal(err)
	}
	first[0], b.encryptedBuffer[0] = 'X', 'Y'
	if s.coalescedPacket.direct != nil || s.coalescedPacket.length != 0 || string(s.writeQueuedPackets()) != "first" ||
		string(s.writeQueuedPackets()) != "second" || !s.bufferedPackets.Empty() {
		t.Fatal("buffered ciphertext was overwritten or reordered")
	}
}
