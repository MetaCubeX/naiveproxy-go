package core

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestEarlyUndecryptablePacketPTO(t *testing.T) {
	for _, reordered := range []bool{true, false} {
		s := activeTestSession(t)
		s.cryptoStream.state = handshakeStart
		s.sentPacketManager.handshakeFinished = false
		s.framer.discard(application)
		s.encryptionLevel = initial
		s.cryptoStream.encryptionEstablished = false
		if err := s.installInitialCrypters("abcdefgh"); err != nil {
			t.Fatal(err)
		}
		now := s.stats.start
		buf := &s.cryptoStream.substreams[initialData].sendBuffer
		buf.saveStreamData([]byte{1, 2})
		buf.onStreamDataConsumed(2)
		s.sentPacketManager.sendTestPacket(1, initial, now, 1234, []quicFrame{cryptoFrame{dataLength: 2}.quicFrame()}, false)
		s.packetCreator.packet.packetNumber = 1
		s.setTestTime(now)
		s.setRetransmissionAlarm()
		normal := s.alarms.deadlines[retransmissionSlot]
		if normal.Sub(now) != 3*initialRTT {
			t.Fatal("unexpected initial timer", normal.Sub(now))
		}
		s.lastReceivedPacketInfo = receivedPacketInfo{receiptTime: now}
		s.onUndecryptablePacket([]byte{0xe0}, handshake, false)
		if s.err != nil {
			t.Fatal(s.err)
		}
		due := now.Add(alarmGranularity)
		if s.nextAlarm(time.Time{}) != due {
			t.Fatal("did not expedite retransmission", s.nextAlarm(time.Time{}))
		}
		if reordered {
			s.onNewEncryptionKeyAvailable(handshake, s.framer.encrypter[initial])
			if s.err != nil {
				t.Fatal(s.err)
			}
			if !testQUICMethod.SetReadSecret(s.cryptoStream.SSL, boringEncryptionLevel(handshake), testAES128, make([]byte, 32)) {
				t.Fatal("SetReadSecret failed")
			}

			s.maybeProcessUndecryptablePackets()
			if s.err != nil {
				t.Fatal(s.err)
			}
			if len(s.undecryptablePackets) != 0 || s.nextAlarm(time.Time{}) != normal {
				t.Fatal("stale first probe", s.nextAlarm(time.Time{}))
			}
			continue
		}
		s.setTestTime(due)
		s.alarms.fireAlarms()
		if s.err != nil {
			t.Fatal(s.err)
		}
		if s.stats.ptoCount != 1 || s.sentPacketManager.pendingTimerTransmissionCount != 0 ||
			s.bufferedPackets.Size() != 1 || s.packetCreator.packet.packetNumber != 3 {
			t.Fatal("first probe did not retransmit the Initial")
		}
		// The second undecryptable datagram must not advance the timer again.
		s.sentPacketManager.consecutivePTOCount = 0
		s.setRetransmissionAlarm()
		normal = s.alarms.deadlines[retransmissionSlot]
		if normal.IsZero() || !normal.After(due.Add(alarmGranularity)) {
			t.Fatal("probe timer", normal)
		}
		s.lastReceivedPacketInfo = receivedPacketInfo{receiptTime: due}
		s.onUndecryptablePacket([]byte{0x40}, application, false)
		if s.err != nil {
			t.Fatal(s.err)
		}
		if s.nextAlarm(time.Time{}) != normal {
			t.Fatal("expedited more than the first PTO")
		}
	}
}

// The fixture observes the worker's pending datagrams without starting it.
func (w *chromiumPacketWriter) finalPackets() [][]byte {
	if !w.finalWrite || len(w.pending) == 0 {
		return nil
	}
	if w.batch == nil {
		return [][]byte{w.packet}
	}
	packets := make([][]byte, w.batch.count)
	for i := range packets {
		packets[i] = w.batch.packet(i)
	}
	return packets
}

func TestConnectionCloseDispatchOrder(t *testing.T) {
	for _, mode := range []string{"send", "silent", "remote", "buffer-busy", "migrating"} {
		t.Run(mode, func(t *testing.T) {
			s := activeTestSession(t)
			visitor := s.testClient()
			s.writer = newChromiumPacketWriter(nil)
			s.writer.forceWriteBlocked = mode == "migrating"
			if mode == "buffer-busy" {
				s.writer.packet = s.writer.buffer[:1]
			}
			s.alarms.deadlines[pingSlot] = s.stats.start.Add(time.Second)
			s.peerIssuedCIDManager.retireConnectionIDAlarm = s.alarmFactory.createAlarm(s.onPeerIssuedConnectionIDRetired)
			s.peerIssuedCIDManager.retireConnectionIDAlarm.set(s.stats.start.Add(time.Second))
			frame := newConnectionCloseFrame(qInternalError, 0, "first error", 0)
			frame.Remote = mode == "remote"
			behavior := sendConnectionClosePacket
			if mode == "silent" {
				behavior = silentClose
			}
			s.closeWithError(frame, behavior)
			s.closeConnection(qNoError, "second error", silentClose)
			if !visitor.closed {
				t.Fatal("close notification deferred past the failing callback")
			}
			packets, writer := s.writer.finalPackets(), s.writer
			if (len(packets) == 1) != (mode == "send") || len(packets) > 1 || !s.bufferedPackets.Empty() {
				t.Fatal("unexpected number of serialized close datagrams", len(packets))
			}
			if !s.pingManager.alarm.deadline().IsZero() || s.peerIssuedCIDManager.retireConnectionIDAlarm.isSet() {
				t.Fatal("connection close left a live alarm")
			}
			stats, length := *s.GetStats(), s.MaxPacketLength()
			s.releaseTransportState()
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			writes := 0
			wire := writeHookConn{Conn: a, write: func(p []byte) (int, error) {
				writes++
				return len(p), nil
			}}
			go writer.writePackets(wire, func() {})
			writer.finishWrite(wire)
			writer.onSocketClosed()
			if (writes == 1) != (mode == "send") || writes > 1 {
				t.Fatal("unexpected number of close writes", writes)
			}
			if s.writer != nil || !s.alarms.permanentlyCancelled || s.visitor != nil || s.sentPacketManager != nil || s.framer != nil {
				t.Fatal("connection retained its writer, callbacks or packet state")
			}
			if *s.GetStats() != stats || s.MaxPacketLength() != length {
				t.Fatal("detached connection lost its final statistics")
			}
			if !visitor.closed || s.err != frame {
				t.Fatal("lost close notification or original failure", s.err)
			}
		})
	}
}

func TestConnectionCloseFlushesAcceptedDatagrams(t *testing.T) {
	s := activeTestSession(t)
	w := newChromiumPacketWriter(nil)
	s.writer = w
	defer w.releaseBatch()
	f := s.scopedPacketFlusher()
	s.sendPing()
	s.packetCreator.flushCurrentPacket()
	if w.buffered == 0 || len(w.pending) != 0 {
		t.Fatal("PING should be in the unsubmitted batch")
	}
	s.closeConnection(qInternalError, "closing", sendConnectionClosePacket)
	f.flush()
	if len(w.pending) != 1 || w.batch == nil || w.batch.count != 2 {
		t.Fatal("did not submit the accepted PING and CONNECTION_CLOSE in one batch")
	}
	for i, want := range []quicFrameType{framePing, frameConnectionClose} {
		_, frames := readApplicationFrames(t, s, w.batch.packet(i))
		if len(frames) > 0 && frames[0].typ == framePadding {
			frames = frames[1:]
		}
		if len(frames) != 1 || frames[0].typ != want {
			t.Fatal("unexpected packet in closing batch", i, frames)
		}
	}
}

func TestDecoderWriteBeforeConnectionClose(t *testing.T) {
	s, decoder, _ := decoderWriteSession(t)
	s.closeConnection(qInternalError, "closing", sendConnectionClosePacket)
	packets := s.writer.finalPackets()
	if len(packets) != 1 || decoder.BufferedDataBytes() != 0 {
		t.Fatal("decoder instructions did not share the closing packet")
	}
	_, frames := readApplicationFrames(t, s, packets[0])
	if len(frames) != 2 ||
		frames[0].typ != frameStream || frames[0].streamFrame.streamID != decoder.id ||
		string(frames[0].streamFrame.dataBuffer) != "\x03\x80" ||
		frames[1].typ != frameConnectionClose || frames[1].connectionCloseFrame.internal != qInternalError {
		t.Fatal("decoder and close order", frames)
	}
}

func TestConnectionReceiveStats(t *testing.T) {
	s := activeTestSession(t)
	stats := s.GetStats()
	if stats.firstDecryptedPacket != noPacketNumber || stats.minRTTUS != s.sentPacketManager.rttStats.initialRTT.Microseconds() ||
		stats.SRTTUS != s.sentPacketManager.rttStats.initialRTT.Microseconds() || stats.egressMTU != uint64(s.MaxPacketLength()) {
		t.Fatalf("before first packet: %+v", stats)
	}
	packet := peerPacket(t, s, 5,
		blockedFrame{streamID: getInvalidStreamID(), offset: 1}.quicFrame(),
		pathResponseFrame{dataBuffer: pathFrameBuffer([]byte("12345678"))}.quicFrame())
	for i := 0; i < 2; i++ {
		s.processUDPPacket(s.reader, packet, s.stats.start)
		if s.err != nil {
			t.Fatal(s.err)
		}
	}
	stats = s.GetStats()
	if stats.firstDecryptedPacket != 5 || stats.packetsReceived != 2 || stats.packetsProcessed != 2 ||
		stats.packetsDropped != 1 || stats.bytesReceived != uint64(2*len(packet)) ||
		stats.blockedFramesReceived != 1 || stats.numPathResponseReceived != 1 || stats.ingressMTU != uint64(len(packet)) {
		t.Fatalf("duplicate packet: %+v", stats)
	}
	if s.onUnauthenticatedPublicHeader(packetHeader{form: ietfShortHeaderPacket, destinationConnectionID: "unissued"}) ||
		stats.packetsDropped != 2 {
		t.Fatal("invalid client CID")
	}
}

func TestAckPostProcessingWithQueuedAck(t *testing.T) {
	s := activeTestSession(t)
	s.lastReceivedPacketInfo.decryptedLevel = application
	s.packetCreator.packet.hasAck = true
	s.postProcessAfterAckFrame(false)
	if s.err != nil {
		t.Fatal("packet builder still owns its ACK", s.err)
	}
	s.packetCreator.packet.hasAck = false
	s.postProcessAfterAckFrame(false)
	if e, ok := s.err.(*ConnectionError); !ok || e.internal != qProtocolViolation {
		t.Fatal("missing opportunistic ACK check", e)
	}
}

func TestRetryUndecryptablePacket(t *testing.T) {
	for _, arrival := range []bool{false, true} {
		s := activeTestSession(t)
		s.cryptoStream.state = handshakeStart
		wire := peerPacket(t, s, 8, pingFrame{}.quicFrame(), paddingFrame{numPaddingBytes: 2}.quicFrame())
		decrypter := s.framer.decrypter[application]
		s.framer.decrypter[application] = nil
		s.encryptionLevel = initial
		receipt := s.stats.start
		s.setTestTime(receipt)
		s.processUDPPacket(s.reader, wire, receipt)
		if s.err != nil || len(s.undecryptablePackets) != 1 {
			t.Fatal("missing packet before key installation", s.err)
		}
		// The caller can reuse the receive buffer while the packet waits.
		stats := s.GetStats()
		if stats.bytesReceived != uint64(len(wire)) || stats.packetsReceived != 1 || stats.packetsProcessed != 0 ||
			stats.undecryptablePacketsReceivedBeforeHandshakeComplete != 1 || stats.ingressMTU != 0 {
			t.Fatalf("undecryptable packet stats: %+v", stats)
		}
		wire[0] ^= 0xff
		s.installDecrypter(application, decrypter)
		now := s.alarms.deadlines[processUndecryptablePacketsSlot]
		if now.IsZero() {
			t.Fatal("missing decrypter alarm")
		}
		if arrival {
			// An initial-level connection cannot retry yet. The next successfully
			// processed datagram must drain the queue even without another alarm.
			s.setTestTime(now)
			s.alarms.fireAlarms()
			if s.err != nil || len(s.undecryptablePackets) != 1 || !s.alarms.deadlines[processUndecryptablePacketsSlot].IsZero() {
				t.Fatal("early alarm consumed pending packet", s.err)
			}
			s.encryptionLevel = application
			next := peerPacket(t, s, 7, pingFrame{}.quicFrame(), paddingFrame{numPaddingBytes: 2}.quicFrame())
			s.setTestTime(now)
			s.processUDPPacket(s.reader, next, now)
			if s.err != nil {
				t.Fatal(s.err)
			}
		} else {
			s.encryptionLevel = application
			s.setTestTime(now)
			s.alarms.fireAlarms()
			if s.err != nil {
				t.Fatal(s.err)
			}
		}
		m := &s.uberReceivedPacketManager.receivedPacketManagers[applicationData]
		if !s.alarms.deadlines[processUndecryptablePacketsSlot].IsZero() || len(s.undecryptablePackets) != 0 ||
			m.ackFrame.largestAcked != 8 || m.timeLargestObserved != receipt || arrival && m.isAwaitingPacket(7) {
			t.Fatal("bad replay state", arrival, m.ackFrame.largestAcked, m.timeLargestObserved)
		}
		stats = s.GetStats()
		if stats.packetsProcessed != stats.packetsReceived || stats.ingressMTU != uint64(len(wire)) {
			t.Fatalf("replayed packet stats: %+v", stats)
		}
	}
}

func TestStopSendingOnZombie(t *testing.T) {
	s := activeTestSession(t)
	s.onMaxStreamsFrame(maxStreamsFrame{streamCount: 1})
	st, err := s.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	st.OnStreamFrame(streamFrame{fin: true})
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	if _, err := st.peekTestRegion(0); err != io.EOF {
		t.Fatal(err)
	}
	st.WriteOrBufferData([]byte("reply"), true)
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.quicConnection.captureOnCanWrite(now)
	if s.err != nil {
		t.Fatal(s.err)
	}
	if !st.isZombie() || !st.isWaitingForAcks() {
		t.Fatal("no outstanding FIN")
	}
	stop := stopSendingFrame{streamID: st.id, ietfErrorCode: 0x10c}.quicFrame()
	if err := s.processFrame(application, stop, now); err != nil {
		t.Fatal(err)
	}
	if !st.rstSent || st.isWaitingForAcks() || len(s.streamMap) != 0 {
		t.Fatal("zombie retained after STOP_SENDING")
	}
	f, ok := s.controlFrameManager.nextFrame()
	if !ok || f.typ != frameRSTStream || f.rstStreamFrame.ietfErrorCode != stop.stopSendingFrame.ietfErrorCode || f.rstStreamFrame.byteOffset != 5 {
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
	now := time.Now()
	for _, tt := range []struct {
		typ    quicFrameType
		wire   uint64
		id     uint32
		code   QuicErrorCode
		detail string
	}{
		{frameStopSending, fStopSending, maxQuicStreamID, qInvalidStreamID, "Received STOP_SENDING for an invalid stream"},
		{frameStream, fStream, maxQuicStreamID, qInvalidStreamID, "Received data for an invalid stream"},
		{frameRSTStream, fRSTStream, maxQuicStreamID, qInvalidStreamID, "Received data for an invalid stream"},
		{frameStopSending, fStopSending, 3, qInvalidStreamID, "Received STOP_SENDING for a read-only stream"},
		{frameRSTStream, fRSTStream, 2, qInvalidStreamID, "Received RESET_STREAM for a write-only stream"},
		{frameWindowUpdate, fMaxStreamData, 3, qWindowUpdateReceivedOnReadUnidirectionalStream, "WindowUpdateFrame received on READ_UNIDIRECTIONAL stream."},
	} {
		s := activeTestSession(t)
		frame := quicFrame{typ: tt.typ}
		switch tt.typ {
		case frameStream:
			frame.streamFrame.streamID = tt.id
		case frameStopSending:
			frame = stopSendingFrame{streamID: tt.id}.quicFrame()
		case frameRSTStream:
			frame = rstStreamFrame{streamID: tt.id}.quicFrame()
		case frameWindowUpdate:
			frame.windowUpdateFrame.streamID = tt.id
		}
		err := s.processFrame(application, frame, now)
		var e *ConnectionError
		if !errors.As(err, &e) || e.internal != tt.code || e.FrameType != tt.wire || e.Reason != tt.detail || len(s.streamMap) != 0 {
			t.Fatalf("frame %#v got %v", tt, err)
		}
	}
	s := activeTestSession(t)
	if err := s.processFrame(application, windowUpdateFrame{streamID: maxQuicStreamID, maxData: 16 << 20}.quicFrame(), now); err != nil || s.flowController.sendWindowOffset != 16<<20 {
		t.Fatal("connection window", err)
	}
}

// Pending streams enter through QuicSession just as they do on HTTP/3.
// The test decoder deliberately leaves application bytes in the sequencer.
type pendingStreamObserver struct {
	streamFrameHandler
	visitor *pendingStreamVisitor
}

func (o *pendingStreamObserver) OnDataAvailable() {
	o.visitor.calls++
}

type pendingStreamVisitor struct {
	bundleApplication
	spdy       *SpdySession
	stream     *Stream
	streamType uint64
	calls      int
}

func (v *pendingStreamVisitor) processReadUnidirectionalPendingStream(pending *pendingStream) *Stream {
	if v.spdy == nil {
		v.spdy = pending.session.testClient().SpdySession
		v.spdy.initializeTestCodecs()
	}
	stream := v.spdy.processReadUnidirectionalPendingStream(pending)
	if stream != nil {
		switch stream.sequencer.stream {
		case v.spdy.receiveControlStream:
			v.streamType = ControlStream
		case v.spdy.qpackEncoderReceiveStream:
			v.streamType = QpackEncoderStream
		case v.spdy.qpackDecoderReceiveStream:
			v.streamType = QpackDecoderStream
		default:
			panic("unknown incoming stream")
		}
		v.stream = stream
		stream.sequencer.stream = &pendingStreamObserver{stream.frameHandler(), v}
	} else if pending.sequencer.ignoreReadData {
		v.stream = &pending.Stream
	}
	return stream
}

func (s *Session) receiveTestFrames(t *testing.T, number uint64, frames ...quicFrame) error {
	t.Helper()
	return s.receiveTestFramesOn(t, s.reader, number, frames...)
}

func (s *Session) receiveTestFramesOn(t *testing.T, reader *chromiumPacketReader, number uint64, frames ...quicFrame) error {
	t.Helper()
	packet := peerPacket(t, s, number, frames...)
	s.processUDPPacket(reader, packet, s.stats.start)
	return s.err
}

type datagramApplication struct {
	ClientApplication
	session  *Session
	received []string
}

func (*datagramApplication) cancelStreamCallbacks()        {}
func (*datagramApplication) MaybeBundleOpportunistically() {}

func (a *datagramApplication) OnDatagramReceived(data []byte) {
	if !a.session.shouldLastPacketInstigateAcks {
		a.session.closeWithError(errors.New("datagram delivered before ACK scheduling"), sendConnectionClosePacket)
		return
	}
	a.received = append(a.received, string(data))
	if string(data) == "stop" {
		a.session.closeWithError(NewConnectionError(uint32(qHTTPFrameError), "stop"), sendConnectionClosePacket)
	}
}

func TestDatagramDelivery(t *testing.T) {
	s := activeTestSession(t)
	frame := func(payload string) quicFrame {
		return datagramFrame{data: []byte(payload), datagramLength: uint16(len([]byte(payload)))}.quicFrame()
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
	if err := s.receiveTestFrames(t, 1, streamFrame{streamID: 3, dataLength: 1, dataBuffer: []byte{0x40}}.quicFrame()); err != nil {
		t.Fatal(err)
	}
	now := s.stats.start
	if s.pingManager.alarm.deadline() != now.Add(PingTimeout) {
		t.Fatal("no ping for pending stream")
	}
	if err := s.receiveTestFrames(t, 2, streamFrame{streamID: 3, offset: 1, dataLength: 1, dataBuffer: []byte{0}}.quicFrame()); err != nil {
		t.Fatal(err)
	}
	if !s.pingManager.alarm.deadline().IsZero() {
		t.Fatal("ping for static stream")
	}
	stream := s.createStream(0)
	if !s.shouldKeepConnectionAlive() {
		t.Fatal("inactive bidirectional stream")
	}
	stream.finSent, stream.finReceived = true, true
	s.streamDraining(stream.id)
	stream.wasDraining = true
	if s.GetNumActiveStreams() != 0 || !s.shouldKeepConnectionAlive() {
		t.Fatal("outgoing draining stream must keep the client session alive")
	}
	s.GoingAway = true
	if !s.shouldKeepConnectionAlive() {
		t.Fatal("GOAWAY stopped keep-alive before the outgoing stream closed")
	}
	stream.closeWriteSide()
	stream.frameHandler().CloseReadSide()
	if s.numOutgoingDrainingStreams != 0 || s.shouldKeepConnectionAlive() {
		t.Fatal("closed stream kept the session alive")
	}
}

func TestUnnegotiatedAckExtensionStopsOnlyCurrentPacket(t *testing.T) {
	for _, frame := range []quicFrame{
		immediateAckFrame{}.quicFrame(),
		ackFrequencyFrame{ackElicitingThreshold: 2, requestedMaxAckDelay: 25 * time.Millisecond}.quicFrame(),
	} {
		s := activeTestSession(t)
		blocked := blockedFrame{streamID: getInvalidStreamID(), offset: 42}.quicFrame()
		if err := s.receiveTestFrames(t, 1, frame, blocked); err != nil {
			t.Fatal(err)
		}
		if s.stats.blockedFramesReceived != 0 || s.stats.packetsProcessed != 1 {
			t.Fatalf("frame %#x did not stop delivery of the current packet", frame.typ)
		}
		if err := s.receiveTestFrames(t, 2, blocked); err != nil || s.stats.blockedFramesReceived != 1 {
			t.Fatalf("frame %#x prevented processing of the next packet: %v", frame.typ, err)
		}
	}
}

func TestConnectionIDClosePackets(t *testing.T) {
	newID := func(seq uint64, id connectionID) quicFrame {
		return newConnectionIDFrame{sequenceNumber: seq, connectionID: id}.quicFrame()
	}
	for _, tt := range []struct {
		name     string
		serverID connectionID
		frames   []quicFrame
		code     QuicErrorCode
		wireCode uint64
		wireType uint64
	}{
		{"empty", "", []quicFrame{newID(1, "one")}, qProtocolViolation, 0xa, fNewConnectionID},
		{"reused", "original", []quicFrame{newID(1, "original")}, qProtocolViolation, 0xa, fNewConnectionID},
		{"limit", "original", []quicFrame{newID(1, "one"), newID(2, "two")}, qConnectionIDLimitError, 0x9, fNewConnectionID},
		{"unissued", "", []quicFrame{retireConnectionIDFrame{}.quicFrame()}, qProtocolViolation, 0xa, fRetireConnectionID},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := activeTestSession(t)
			s.replaceInitialServerConnectionID(tt.serverID)
			s.writer = newChromiumPacketWriter(nil)
			err := s.receiveTestFrames(t, 1, tt.frames...)
			if err == nil || s.err != err || s.stats.packetsProcessed != 1 || s.shouldLastPacketInstigateAcks {
				t.Fatalf("expected a local close, got %v (connection %v)", err, s.err)
			}
			packets := s.writer.finalPackets()
			if len(packets) != 1 {
				t.Fatal("close datagrams", len(packets))
			}
			s.framer.expectedClientConnectionIDLength = uint8(len(tt.serverID))
			_, frames := readApplicationFrames(t, s, packets[0])
			if len(frames) != 2 || frames[0].typ != frameAck || frames[1].typ != frameConnectionClose {
				t.Fatalf("expected ACK and CONNECTION_CLOSE, got %+v", frames)
			}
			close := frames[1].connectionCloseFrame
			if close.Code != tt.wireCode || close.internal != tt.code || close.FrameType != tt.wireType {
				t.Fatalf("unexpected close %#v", close)
			}
		})
	}
}

func TestConnectionCloseUsesDefaultPath(t *testing.T) {
	for _, probeID := range []connectionID{"probe", "longer"} {
		s := activeTestSession(t)
		s.replaceInitialServerConnectionID("valid")
		s.writer = newChromiumPacketWriter(nil)
		// A protocol error can close the connection from within the
		// temporary address context of a PATH_CHALLENGE.
		scope := s.packetCreator.scopedPeerAddressContext("", probeID)
		s.closeConnection(qInternalError, "closing during probe", sendConnectionClosePacket)
		if s.packetCreator.serverConnectionID != probeID {
			t.Fatal("close did not restore the probing context")
		}
		scope.restore()
		packets := s.writer.finalPackets()
		if len(packets) != 1 {
			t.Fatal("close datagrams", len(packets))
		}
		s.framer.expectedClientConnectionIDLength = uint8(len("valid"))
		header, frames := readApplicationFrames(t, s, packets[0])
		if header.destinationConnectionID != "valid" || len(frames) != 1 || frames[0].typ != frameConnectionClose {
			t.Fatalf("close on wrong path: id=%q, frames=%+v", header.destinationConnectionID, frames)
		}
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
		s.uberReceivedPacketManager.receivedPacketManagers[applicationData].recordPacketReceived(&packetHeader{packetNumber: 8}, time.Now())
		s.writer = newChromiumPacketWriter(nil)
		s.closeWithError(&ConnectionError{Code: 0x103, Application: true, Reason: "test close", internal: qIETFGQUICErrorMissing}, sendConnectionClosePacket)
		packets := s.writer.finalPackets()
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
			case frameAck:
				ackReceived = largestAcked(f.ackFrame) == 8 && !closeReceived
			case frameConnectionClose:
				closeReceived = f.connectionCloseFrame.Application && f.connectionCloseFrame.Code == 0x103 && f.connectionCloseFrame.Reason == "test close"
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
	t.Run("same batch", func(t *testing.T) { testOpportunisticAckAfterFullPacket(t, 0) })
	t.Run("last slot", func(t *testing.T) { testOpportunisticAckAfterFullPacket(t, maxPacketsPerBatch-1) })
}

func testOpportunisticAckAfterFullPacket(t *testing.T, used int) {
	s := activeTestSession(t)
	m := &s.uberReceivedPacketManager.receivedPacketManagers[applicationData]
	m.recordPacketReceived(&packetHeader{packetNumber: 23}, s.stats.start)
	m.ackTimeout = s.stats.start.Add(time.Millisecond)
	writer := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = writer
	defer writer.releaseBatch()
	for i := 0; i < used; i++ {
		writer.writePacket([]byte{byte(i)})
	}
	f := s.scopedPacketFlusher()
	p := &s.packetCreator
	if p.packet.encryptionLevel != application || !p.addFrame(paddingFrame{numPaddingBytes: -1}.quicFrame(), notRetransmission) || p.bytesFree() != 0 {
		t.Fatal("expected full packet before opportunistic ACK")
	}
	s.quicConnection.maybeBundleOpportunistically(notRetransmission)
	if !p.packet.hasAck || !m.ackTimeout.IsZero() || m.ackFrameUpdated || m.lastSentLargestAcked != 23 {
		t.Fatal("full packet did not flush before the ACK retry")
	}
	f.flush()
	if s.err != nil || len(writer.pending) != 1 || writer.batch == nil {
		t.Fatal("full packet", s.err)
	}
	<-writer.pending
	wire := writer.batch.packet(used)
	if _, frames := readApplicationFrames(t, s, wire); len(frames) != 1 || frames[0].typ != framePadding {
		t.Fatal("unexpected first packet", frames)
	}
	if used == 0 {
		if writer.batch.count != 2 || !s.bufferedPackets.Empty() {
			t.Fatal("writer omitted the ACK from the batch")
		}
		wire = writer.batch.packet(1)
	} else {
		if writer.batch.count != maxPacketsPerBatch || s.bufferedPackets.Size() != 1 {
			t.Fatal("writer did not retain the deferred ACK")
		}
		writer.onWriteComplete(datagramWrite{n: len(wire)})
		s.writeIfNotBlocked()
		if s.err != nil || len(writer.pending) != 1 {
			t.Fatal("second packet", s.err)
		}
		wire = <-writer.pending
	}
	_, frames := readApplicationFrames(t, s, wire)
	if len(frames) != 1 || frames[0].typ != frameAck || largestAcked(frames[0].ackFrame) != 23 || !m.ackTimeout.IsZero() || m.ackFrameUpdated {
		t.Fatal("missing deferred ACK", frames)
	}
}

func TestOpportunisticAckDeferredAtProbeLimit(t *testing.T) {
	s := activeTestSession(t)
	writer := &chromiumPacketWriter{packet: []byte("pending"), pending: make(chan []byte, 1)}
	s.writer = writer
	s.sentPacketManager.pendingTimerTransmissionCount = 1
	m := &s.uberReceivedPacketManager.receivedPacketManagers[applicationData]
	m.recordPacketReceived(&packetHeader{packetNumber: 23}, s.stats.start)
	deadline := s.stats.start.Add(time.Millisecond)
	m.ackTimeout, s.alarms.deadlines[ackSlot] = deadline, deadline

	// The probe can bypass a blocked writer once. Flushing the full
	// packet spends that allowance before the ACK can start a new one.
	f := s.scopedPacketFlusher()
	p := &s.packetCreator
	if p.packet.encryptionLevel != application || !p.addFrame(paddingFrame{numPaddingBytes: -1}.quicFrame(), notRetransmission) {
		t.Fatal("missing full packet")
	}
	s.quicConnection.maybeBundleOpportunistically(notRetransmission)
	f.flush()
	if s.err != nil {
		t.Fatal(s.err)
	}
	if !m.ackFrameUpdated || m.ackTimeout != deadline || m.lastSentLargestAcked != noPacketNumber || s.alarms.deadlines[ackSlot] != deadline ||
		s.sentPacketManager.pendingTimerTransmissionCount != 0 || len(writer.pending) != 0 || s.bufferedPackets.Size() != 1 || string(writer.packet) != "pending" {
		t.Fatal("ACK or blocked packet lost", m.ackFrameUpdated, m.ackTimeout, m.lastSentLargestAcked, s.alarms.deadlines[ackSlot], s.bufferedPackets.Size())
	}
	writer.onWriteComplete(datagramWrite{n: len(writer.packet)})
	s.writeIfNotBlocked()
	if s.err != nil || len(writer.pending) != 1 {
		t.Fatal("expected queued probe", s.err)
	}
	wire := <-writer.pending
	if _, frames := readApplicationFrames(t, s, wire); len(frames) != 1 || frames[0].typ != framePadding {
		t.Fatal("unexpected probe", frames)
	}
	writer.onWriteComplete(datagramWrite{n: len(wire)})
	s.setTestTime(deadline)
	s.alarms.fireAlarms()
	if s.err != nil || len(writer.pending) != 1 {
		t.Fatal("expected deferred ACK", s.err)
	}
	_, frames := readApplicationFrames(t, s, <-writer.pending)
	if len(frames) != 1 || frames[0].typ != frameAck || largestAcked(frames[0].ackFrame) != 23 || m.ackFrameUpdated || !s.alarms.deadlines[ackSlot].IsZero() {
		t.Fatal("missing deferred ACK", frames)
	}
}

func TestCloseAckAfterFullPacket(t *testing.T) {
	s := activeTestSession(t)
	s.writer = newChromiumPacketWriter(nil)
	s.uberReceivedPacketManager.receivedPacketManagers[applicationData].recordPacketReceived(&packetHeader{packetNumber: 17}, s.stats.start)
	f := s.scopedPacketFlusher()
	p := &s.packetCreator
	if p.packet.encryptionLevel != application || !p.addFrame(paddingFrame{numPaddingBytes: -1}.quicFrame(), notRetransmission) || p.bytesFree() != 0 {
		t.Fatal("expected a full packet before close")
	}
	e := newConnectionCloseFrame(qInternalError, 0, "closing", 0)
	s.closeWithError(e, sendConnectionClosePacket)
	f.flush()
	packets := s.writer.finalPackets()
	if len(packets) != 2 {
		t.Fatal("close datagrams", len(packets))
	}
	_, full := readApplicationFrames(t, s, packets[0])
	_, last := readApplicationFrames(t, s, packets[1])
	if len(full) != 1 || full[0].typ != framePadding || len(last) != 2 || last[0].typ != frameAck || largestAcked(last[0].ackFrame) != 17 || last[1].typ != frameConnectionClose {
		t.Fatal("missing ACK after flushing full packet", full, last)
	}
}

func TestClosingFlightAcrossEncryptionLevels(t *testing.T) {
	for _, applicationError := range []bool{false, true} {
		s := activeTestSession(t)
		s.cryptoStream.state = handshakeComplete
		s.sentPacketManager.handshakeFinished = false
		for level := initial; level < application; level++ {
			s.framer.encrypter[level] = s.framer.encrypter[application]
			s.framer.decrypter[level] = s.framer.decrypter[application]
		}
		for space := initialData; space <= applicationData; space++ {
			// Reserve a whole packet for the largest application-space ACK.
			ranges := [spaceCount]uint64{32, 96, maxAckRanges}
			for i := maxAckRanges - ranges[space] + 1; i <= maxAckRanges; i++ {
				s.uberReceivedPacketManager.receivedPacketManagers[space].recordPacketReceived(&packetHeader{packetNumber: i << 20}, s.stats.start)
			}
		}
		e := newConnectionCloseFrame(qInternalError, 0, string(bytes.Repeat([]byte("x"), maxErrorStringLength)), 0)
		if applicationError {
			e = &ConnectionError{Code: 0x103, Application: true, Reason: "application detail", internal: qIETFGQUICErrorMissing}
		}
		s.writer = newChromiumPacketWriter(nil)
		s.bufferedPackets.PushBack([]byte("obsolete"))
		// The first Handshake packet in the closing flight retires the
		// client's Initial keys. Give the peer its keys before the flush.
		k := testPeerFramer(s.framer)
		s.closeWithError(e, sendConnectionClosePacket)
		if !s.cryptoStream.initialKeysDropped || s.framer.encrypter[initial] != nil {
			t.Fatal("closing flight skipped OnHandshakePacketSent")
		}
		datagrams := s.writer.finalPackets()
		if len(datagrams) < 2 || !s.bufferedPackets.Empty() || s.coalescedPacket.length != 0 || s.packetCreator.hasPendingFrames() {
			t.Fatal("incomplete close flight", len(datagrams))
		}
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
					case framePadding:
					case frameAck:
						if l == earlyData || closes[l] != 0 || largestAcked(f.ackFrame) != maxAckRanges<<20 {
							t.Fatal("unexpected closing ACK", l)
						}
						acks[l]++
					case frameConnectionClose:
						closes[l]++
						if applicationError && (l == initial || l == handshake) {
							if f.connectionCloseFrame.Application || f.connectionCloseFrame.Code != 0xc || f.connectionCloseFrame.Reason != "" {
								t.Fatal("revealed application error", l, f.connectionCloseFrame)
							}
						} else if f.connectionCloseFrame.Application != applicationError || f.connectionCloseFrame.Code != e.Code {
							t.Fatal("wrong close", l, f.connectionCloseFrame)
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
		s.uberReceivedPacketManager.receivedPacketManagers[applicationData].recordPacketReceived(&packetHeader{packetNumber: i << 20}, s.stats.start)
	}
	e := newConnectionCloseFrame(qInternalError, 0, string(make([]byte, maxErrorStringLength)), 0)
	s.writer = newChromiumPacketWriter(nil)
	s.closeWithError(e, sendConnectionClosePacket)
	packets := s.writer.finalPackets()
	if len(packets) != 2 {
		t.Fatal("close datagrams", len(packets))
	}
	if s.stats.packetsSent != 2 || s.stats.bytesSent != uint64(len(packets[0])+len(packets[1])) {
		t.Fatal("missing terminal packet accounting", s.stats.packetsSent, s.stats.bytesSent)
	}
	peer := testPeerFramer(s.framer)
	for i, typ := range []quicFrameType{frameAck, frameConnectionClose} {
		h, plaintext, next := readPacket(t, peer, packets[i])
		r := newReader(plaintext)
		n := 0
		err := s.framer.collectIETFFrameData(&r, application, func(f quicFrame) error {
			n++
			if f.typ != typ || typ == frameAck && largestAcked(f.ackFrame) != maxAckRanges<<20 || typ == frameConnectionClose && f.connectionCloseFrame.Code != e.Code {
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
	last := peerPacket(t, s, 19, pingFrame{}.quicFrame(), paddingFrame{numPaddingBytes: 2}.quicFrame())
	full := bytes.Join([][]byte{first, first, last}, nil)
	s.lastReceivedPacketInfo.length = uint64(len(full))
	if ok := s.framer.processPacket(full); ok || s.err != nil || s.framer.errorCode != qDecryptionFailure {
		t.Fatal("missing key", ok, s.err)
	}
	q := &s.receivedCoalescedPackets
	if q.Size() != 1 || s.stats.numCoalescedPacketsReceived != 1 || s.stats.numCoalescedPacketsProcessed != 0 || !bytes.Equal(*q.Front(), full[len(first):]) {
		t.Fatal("tail was not queued during header processing")
	}
	for i := range full {
		full[i] = 0
	}
	ok := s.maybeProcessCoalescedPackets()
	if !ok || s.err != nil {
		t.Fatal("coalesced packet processing", ok, s.err)
	}
	if !q.Empty() || s.stats.numCoalescedPacketsReceived != 2 || s.stats.numCoalescedPacketsProcessed != 1 ||
		s.lastReceivedPacketInfo.packetNumber != 19 || s.lastReceivedPacketInfo.length != uint64(len(full)) {
		t.Fatal("unexpected queue or metadata", q.Size(), s.stats.numCoalescedPacketsReceived, s.stats.numCoalescedPacketsProcessed, s.lastReceivedPacketInfo)
	}
	// A malformed or differently addressed tail is ignored.
	for _, tail := range [][]byte{{0}, unhex(t, "e00000000101ff000100")} {
		if ok := s.framer.processPacket(append(bytes.Clone(first), tail...)); ok || s.err != nil || !q.Empty() || s.stats.numCoalescedPacketsReceived != 2 {
			t.Fatal("invalid coalesced header was queued", ok, s.err)
		}
	}
}

func TestFlushBeforeQueuedReceive(t *testing.T) {
	for _, mode := range []string{"coalesced", "undecryptable"} {
		t.Run(mode, func(t *testing.T) {
			s := activeTestSession(t)
			now := s.stats.start
			packet := peerPacket(t, s, 2, pingFrame{}.quicFrame(), paddingFrame{numPaddingBytes: 2}.quicFrame())
			s.setTestTime(now)
			f := s.scopedPacketFlusher()
			defer f.clear()
			p := &s.packetCreator
			if p.packet.encryptionLevel != application || !p.addFrame(pingFrame{}.quicFrame(), notRetransmission) {
				t.Fatal("missing pending frame")
			}
			if mode == "coalesced" {
				s.onCoalescedPacket(packet)
				packet[0] = 0 // the UDP reader is free to reuse the original datagram
				processed := s.maybeProcessCoalescedPackets()
				if s.err != nil || !processed || s.stats.numCoalescedPacketsReceived != 1 || s.stats.numCoalescedPacketsProcessed != 1 || !s.receivedCoalescedPackets.Empty() {
					t.Fatal("coalesced packet", processed, s.err)
				}
			} else {
				s.queueUndecryptablePacket(packet, application)
				s.maybeProcessUndecryptablePackets()
				if s.err != nil || len(s.undecryptablePackets) != 0 || s.stats.packetsProcessed != 1 {
					t.Fatal("previously undecryptable packet", s.err)
				}
			}
			if s.packetCreator.hasPendingFrames() || s.stats.packetsSent != 1 {
				t.Fatal("did not serialize the previous packet before the next receive", s.stats.packetsSent)
			}
		})
	}
}

func TestACKCancelsPTOWhileWriterBusy(t *testing.T) {
	s := activeTestSession(t)
	now := s.stats.start
	s.sentPacketManager.sendTestPacket(1, application, now, 100, []quicFrame{pingFrame{}.quicFrame()}, false)
	s.packetCreator.packet.packetNumber = 1
	s.setTestTime(now)
	s.setRetransmissionAlarm()
	if s.alarms.deadlines[retransmissionSlot].IsZero() {
		t.Fatal("PTO not armed")
	}
	writer := &chromiumPacketWriter{packet: []byte("pending")}
	s.writer = writer
	ack := &ackFrame{largestAcked: 1, packets: packetNumberQueue{{1, 2}}}
	pkt := peerPacket(t, s, 1, ack.quicFrame())
	now = now.Add(20 * time.Millisecond)
	s.setTestTime(now)
	s.processUDPPacket(s.reader, pkt, now)
	if s.err != nil {
		t.Fatal(s.err)
	}
	if s.pendingRetransmissionAlarm || !s.alarms.deadlines[retransmissionSlot].IsZero() || s.sentPacketManager.unackedPackets.hasInFlightPackets() || string(writer.packet) != "pending" {
		t.Fatal("stale alarm after final ACK", s.pendingRetransmissionAlarm, s.alarms.deadlines[retransmissionSlot])
	}
}

func TestPathResponsePrecedesDueACK(t *testing.T) {
	s := activeTestSession(t)
	writer := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = writer
	now := s.stats.start
	first := peerPacket(t, s, 1, pingFrame{}.quicFrame(), paddingFrame{numPaddingBytes: 2}.quicFrame())
	s.setTestTime(now)
	s.processUDPPacket(s.reader, first, now)
	if s.err != nil {
		t.Fatal(s.err)
	}
	if !s.alarms.deadlines[ackSlot].After(now) || s.alarms.deadlines[ackSlot] != s.uberReceivedPacketManager.getEarliestAckTimeout() || writer.isWriteBlocked() {
		t.Fatal("missing delayed ACK", s.alarms.deadlines[ackSlot], s.uberReceivedPacketManager.getEarliestAckTimeout())
	}
	// OnPathChallengeFrame adds the first response while processing
	// the packet. The flusher appends the now-due ACK to that response.
	second := peerPacket(t, s, 2, pathChallengeFrame{dataBuffer: pathFrameBuffer([]byte("abcdefgh"))}.quicFrame(),
		pathChallengeFrame{dataBuffer: pathFrameBuffer([]byte("12345678"))}.quicFrame())
	s.setTestTime(now)
	s.processUDPPacket(s.reader, second, now)
	if s.err != nil {
		t.Fatal(s.err)
	}
	if !s.alarms.deadlines[ackSlot].IsZero() || !s.uberReceivedPacketManager.getEarliestAckTimeout().IsZero() || len(writer.pending) != 1 || !s.bufferedPackets.Empty() {
		t.Fatal("expected one response with a bundled ACK")
	}
	_, frames := readApplicationFrames(t, s, <-writer.pending)
	if len(frames) != 3 || frames[0].typ != framePadding || frames[1].typ != framePathResponse || string(frames[1].pathResponseFrame.dataBuffer[:]) != "abcdefgh" ||
		frames[2].typ != frameAck || largestAcked(frames[2].ackFrame) != 2 {
		t.Fatal("unexpected response", frames)
	}
}

func TestResponseWriterOwnsPendingDatagram(t *testing.T) {
	s := activeTestSession(t)
	writer := &chromiumPacketWriter{pending: make(chan []byte, 2)}
	s.writer = writer
	now := s.stats.start
	deliver := func(pn uint64, data string) {
		t.Helper()
		pkt := peerPacket(t, s, pn, pathChallengeFrame{dataBuffer: pathFrameBuffer([]byte(data))}.quicFrame())
		s.setTestTime(now)
		s.processUDPPacket(s.reader, pkt, now)
		if s.err != nil {
			t.Fatal(s.err)
		}
		if s.packetCreator.flusherAttached || s.pendingRetransmissionAlarm {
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
	writer.onWriteComplete(datagramWrite{n: len(sent)})
	s.setTestTime(now)
	s.writeIfNotBlocked()
	if s.err != nil {
		t.Fatal(s.err)
	}
	if len(writer.pending) != 1 || !s.bufferedPackets.Empty() {
		t.Fatal("expected an ACK after releasing the writer")
	}
	// AddPaddedFrameWithRetry cannot start a packet on the blocked path.
	// The second challenge still elicits an ACK, but no delayed response.
	_, frames := readApplicationFrames(t, s, <-writer.pending)
	if len(frames) != 1 || frames[0].typ != frameAck || largestAcked(frames[0].ackFrame) != 2 {
		t.Fatalf("unexpected frames after writer release: %+v", frames)
	}
}

func TestCanWriteAndOrder(t *testing.T) {
	s := activeTestSession(t)
	s.writer.forceWriteBlocked = false
	s.alarms.deadlines[sendSlot] = s.stats.start.Add(time.Second)
	if s.canWrite(hasRetransmittableData) || !s.canWrite(noRetransmittableData) {
		t.Fatal("pacing should not block an ACK-only packet")
	}
	s.sentPacketManager.pendingTimerTransmissionCount++
	if !s.canWrite(hasRetransmittableData) {
		t.Fatal("paced PTO")
	}
	s.framer.isProcessingPacket = true
	s.framer.encrypter[initial] = s.framer.encrypter[application]
	if s.canWrite(noRetransmittableData) {
		t.Fatal("wrote while processing Initial")
	}
	s.sentPacketManager.unackedPackets.largestSentPacket = 9
	old := serializedPacket{packetNumber: 8}
	handled := s.writePacket(&old)
	if e, ok := s.err.(*ConnectionError); !handled || !ok || e.internal != qInternalError || e.Reason != "Packet written out of order." {
		t.Fatal("out-of-order write", e)
	}
}

func TestSerializedPacketFate(t *testing.T) {
	s := activeTestSession(t)
	s.writer.forceWriteBlocked = false
	c := &s.coalescedPacket
	c.limit = uint16(s.MaxPacketLength())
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
	s.sentPacketManager.handshakeFinished = false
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
	f := s.captureFlusher(s.stats.start)
	p := &s.packetCreator
	if p.packet.encryptionLevel != application || !s.sendControlFrame(pingFrame{}.quicFrame()) {
		t.Fatal("PING rejected")
	}
	if s.packetCreator.hasPendingFrames() || s.stats.pingFramesSent != 1 || len(s.firstTestPacket()) == 0 {
		t.Fatal("PING was not serialized in SendControlFrame")
	}
	wire := f.capture()
	if s.err != nil || len(wire) == 0 {
		t.Fatal("PING datagram", s.err)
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
	s.controlFrameManager.writeOrBufferWindowUpdate(getInvalidStreamID(), 16<<20)
	control, ok := s.controlFrameManager.nextFrame()
	if !ok {
		t.Fatal("control")
	}
	s.controlFrameManager.onControlFrameSent(control)
	frames := []quicFrame{
		streamFrame{streamID: 0, dataLength: 9, dataBuffer: []byte("abcdefghi"), fin: true}.quicFrame(),
		control,
		pingFrame{}.quicFrame(), // no control frame ID
	}
	now := s.stats.start
	s.sentPacketManager.sendTestPacket(1, application, now, 100, frames, false)
	s.packetCreator.packet.packetNumber = 1
	s.setTestTime(now)
	s.setRetransmissionAlarm()
	now = s.alarms.deadlines[retransmissionSlot]
	writer := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = writer
	s.setTestTime(now)
	s.alarms.fire(retransmissionSlot)
	if s.err != nil {
		t.Fatal(s.err)
	}
	if !s.coalescingDone || len(writer.pending) != 1 || s.inProbeTimeOut {
		t.Fatal("post-handshake PTO should go directly to the writer")
	}
	h, frames := readApplicationFrames(t, s, <-writer.pending)
	if h.packetNumber != 3 || len(frames) != 3 {
		t.Fatalf("probe %#v", frames)
	}
	info := s.sentPacketManager.unackedPackets.getTransmissionInfo(h.packetNumber)
	if info == nil || info.transmissionType != ptoRetransmission || len(info.retransmittableFrames) != 3 ||
		info.retransmittableFrames[2].windowUpdateFrame.controlFrameID != control.windowUpdateFrame.controlFrameID {
		t.Fatal("missing control frame ID", info)
	}
	a, b, f := frames[0], frames[1], frames[2]

	if a.typ != frameStream || a.streamFrame.offset != 0 || a.streamFrame.fin || string(a.streamFrame.dataBuffer) != "abc" ||
		b.typ != frameStream || b.streamFrame.offset != 6 || !b.streamFrame.fin || string(b.streamFrame.dataBuffer) != "ghi" ||
		f.typ != frameWindowUpdate || f.windowUpdateFrame.streamID != getInvalidStreamID() ||
		f.windowUpdateFrame.maxData != control.windowUpdateFrame.maxData {
		t.Fatalf("frames %#v", frames)
	}
	if s.controlFrameManager.willingToWrite() || !s.streamsWithPendingRetransmission.Empty() || s.sentPacketManager.unackedPackets.packets.At(0).state != ptoRetransmitted {
		t.Fatal("PTO altered loss queues")
	}
	st.sendBuffer.onStreamDataAcked(0, 9)
	st.finLost = true
	s.setTestTime(now)
	flusher := s.scopedPacketFlusher()
	defer flusher.clear()
	onlyFin := &flusher.conn.packetCreator
	// The first probe used its transmission token. A second write must
	// wait for its completion even when only the FIN is outstanding.
	if st.retransmitStreamData(0, 9, true, ptoRetransmission) || len(onlyFin.queuedFrames) != 0 || !st.finLost {
		t.Fatal("second probe passed a blocked writer")
	}
	writer.onWriteComplete(datagramWrite{n: len(writer.packet)})
	if !st.retransmitStreamData(0, 9, true, ptoRetransmission) || len(onlyFin.queuedFrames) != 1 ||
		!onlyFin.queuedFrames[0].streamFrame.fin || onlyFin.queuedFrames[0].streamFrame.offset != 9 ||
		onlyFin.queuedFrames[0].streamFrame.dataLength != 0 {
		t.Fatal("FIN-only probe", onlyFin)
	}
	if !st.finLost {
		t.Fatal("a FIN-only probe must not consume a pending loss retransmission")
	}
}

func TestCoalescedHandshakeProbe(t *testing.T) {
	s := activeTestSession(t)
	s.sentPacketManager.handshakeFinished = false
	s.cryptoStream.state = handshakeComplete
	now := s.stats.start
	for _, l := range []encryptionLevel{initial, handshake} {
		s.framer.encrypter[l] = s.framer.encrypter[application]
		b := &s.cryptoStream.substreams[getPacketNumberSpace(l)].sendBuffer
		body := []byte("handshake bytes")
		b.saveStreamData(body)
		b.onStreamDataConsumed(uint64(len(body)))
		s.sentPacketManager.sendTestPacket(s.packetCreator.nextSendingPacketNumber(), l, now, 1200, []quicFrame{cryptoFrame{dataLength: uint16(len(body)), dataBuffer: body}.quicFrame()}, false)
		s.packetCreator.packet.packetNumber = s.packetCreator.nextSendingPacketNumber()
		now = now.Add(time.Millisecond)
	}
	st := s.createStream(0)
	body := make([]byte, 1024)
	st.sendBuffer.saveStreamData(body)
	st.sendBuffer.onStreamDataConsumed(uint64(len(body)))
	s.sentPacketManager.sendTestPacket(s.packetCreator.nextSendingPacketNumber(), application, now, 1100, []quicFrame{streamFrame{streamID: 0, dataLength: uint16(len(body)), dataBuffer: body}.quicFrame()}, false)
	s.packetCreator.packet.packetNumber = s.packetCreator.nextSendingPacketNumber()
	s.setTestTime(now)
	s.setRetransmissionAlarm()
	now = s.alarms.deadlines[retransmissionSlot]
	// The flight above includes a Handshake packet. The first-send
	// notification has already been delivered for this synthetic peer.
	s.handshakePacketSent = true
	s.packetCreator.setMaxPacketLength(450)
	writer := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = writer
	s.setTestTime(now)
	s.alarms.fire(retransmissionSlot)
	if s.err != nil {
		t.Fatal(s.err)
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
			if f.typ != framePadding {
				frames = append(frames, f)
			}
			return nil
		})
		info := s.sentPacketManager.unackedPackets.getTransmissionInfo(h.packetNumber)
		if err != nil || info == nil || info.transmissionType != ptoRetransmission || h.getEncryptionLevel() != l || len(frames) != 1 || len(frames[0].testPayload()) == 0 {
			t.Fatal("missing retransmission", l, frames, err)
		}
		wire = rest
	}

	if len(wire) != 0 {
		t.Fatal("unexpected trailing packet", len(wire))
	}
	if s.sentPacketManager.unackedPackets.packets.At(0).state != ptoRetransmitted || s.sentPacketManager.unackedPackets.packets.At(1).state != ptoRetransmitted || s.sentPacketManager.unackedPackets.packets.At(2).state != outstanding {
		t.Fatal("partially retransmitted packet is no longer outstanding")
	}
}

func TestReducedEarlyDataLimits(t *testing.T) {
	for _, tt := range []struct {
		name     string
		which    int
		limit    uint64
		rejected bool
		code     QuicErrorCode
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
			p := newTransportParameters(IsServer)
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
			if code, details := s.processTransportParameters(p, true); code != qNoError {
				t.Fatal(code, details)
			}
			s.wasZeroRTTRejected = tt.rejected
			s.framer.currentFrameType = fCrypto
			s.writer = newChromiumPacketWriter(nil)
			s.onConfigNegotiated()
			s.framer.currentFrameType = 0
			err := s.err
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
			packets := s.writer.finalPackets()
			if len(packets) != 1 {
				t.Fatal("expected one transport close", len(packets))
			}
			_, frames := readApplicationFrames(t, s, packets[0])
			if len(frames) != 1 || frames[0].typ != frameConnectionClose || frames[0].connectionCloseFrame.FrameType != fCrypto {
				t.Fatalf("lost the triggering CRYPTO frame in CONNECTION_CLOSE: %+v", frames)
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
		frames := []quicFrame{streamFrame{streamID: 3, dataLength: uint16(len(tt.prefix)), dataBuffer: tt.prefix, fin: !tt.reset}.quicFrame()}
		if tt.reset {
			frames = append(frames, rstStreamFrame{streamID: 3, byteOffset: uint64(len(tt.prefix)), ietfErrorCode: 0x102}.quicFrame())
		}
		err := s.receiveTestFrames(t, 1, frames...)
		if !tt.fail {
			if err != nil || s.Err() != nil || v.stream != nil || !s.pendingStreamMap.Empty() || len(s.streamMap) != 0 {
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
			if err := s.receiveTestFrames(t, 1, streamFrame{streamID: 3, fin: true, dataLength: uint16(len(data)), dataBuffer: data}.quicFrame()); err != nil {
				t.Fatalf("type %d with FIN: %v", typ, err)
			}
			st := v.stream
			if st == nil || !st.isStatic || v.calls != 1 || !st.finReceived || !s.pendingStreamMap.Empty() || st.sequencer.numBytesConsumed() != 1 {
				t.Fatal("pending FIN was lost or replayed", typ, v.calls)
			}
			if st.pendingDuration%time.Microsecond != 0 || (s.stats.numTotalPendingStreams != 0) != (st.pendingDuration != 0) {
				t.Fatal("pending stream clock", st.pendingDuration, s.stats.numTotalPendingStreams)
			}
			if got := st.sequencer.GetReadableRegion(); !bytes.Equal(got, payload) {
				t.Fatal("payload", typ, got)
			}
			st.sequencer.MarkConsumed(uint64(len(payload)))
			if st.readSideClosed || s.streamMap[3] != st || !st.sequencer.isClosed() || s.Err() != nil {
				t.Fatal("consuming final bytes removed the static stream", typ, s.Err())
			}
			err := s.receiveTestFrames(t, 2, streamFrame{streamID: 3, offset: uint64(len(data)), fin: true}.quicFrame())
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
	if err := s.receiveTestFrames(t, 1, streamFrame{streamID: 3, dataLength: 1, dataBuffer: []byte{0x40}}.quicFrame()); err != nil {
		t.Fatal(err)
	}
	it := s.pendingStreamMap.Find(3)
	if it == nil {
		t.Fatal("missing pending stream")
	}
	pending := it.Value()
	if pending == nil || v.stream != nil || pending.sequencer.numBytesConsumed() != 0 || pending.flowController.bytesConsumed != 0 {
		t.Fatal("consumed partial type")
	}
	pending.creationTime = s.stats.start.Add(-time.Millisecond)
	if err := s.receiveTestFrames(t, 2, streamFrame{streamID: 3, offset: 1, dataLength: 3, dataBuffer: []byte{2, 3, 4}}.quicFrame()); err != nil {
		t.Fatal(err)
	}
	st := v.stream
	if st != &pending.Stream || v.streamType != 2 || v.calls != 1 || s.stats.numTotalPendingStreams != 1 || !s.pendingStreamMap.Empty() || s.streamMap[3] != st ||
		st.sequencer.numBytesConsumed() != 2 || st.flowController.bytesConsumed != 2 || s.flowController.bytesConsumed != 2 {
		t.Fatal("type", v.streamType, v.calls)
	}
	if st.sequencer.levelTriggered {
		t.Fatal("QPACK receive stream uses edge-triggered notifications")
	}
	b := st.sequencer.GetReadableRegion()
	if len(b) != 2 || b[0] != 3 || b[1] != 4 {
		t.Fatal(b)
	}
	st.sequencer.MarkConsumed(uint64(len(b)))
}

func TestUnknownStreamBundlesBeforeNextFrame(t *testing.T) {
	for _, paced := range []bool{false, true} {
		for _, first := range []bool{false, true} {
			s := activeTestSession(t)
			s.application = &pendingStreamVisitor{}
			s.writer = &chromiumPacketWriter{pending: make(chan []byte, 1)}
			if paced {
				s.alarms.deadlines[sendSlot] = s.stats.start.Add(time.Second)
			}
			stream := streamFrame{streamID: 3, dataLength: 1, dataBuffer: []byte{0x21}}.quicFrame()
			challenge := pathChallengeFrame{dataBuffer: pathFrameBuffer([]byte("12345678"))}.quicFrame()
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
			if len(frames) != 4 || frames[0].typ != framePadding ||
				frames[ack].typ != frameAck || largestAcked(frames[ack].ackFrame) != 1 ||
				frames[stop].typ != frameStopSending || frames[stop].stopSendingFrame.streamID != 3 || frames[stop].stopSendingFrame.ietfErrorCode != 0x103 ||
				frames[response].typ != framePathResponse || frames[response].pathResponseFrame.dataBuffer != challenge.pathChallengeFrame.dataBuffer ||
				s.controlFrameManager.hasBufferedFrames() || paced == s.alarms.deadlines[sendSlot].IsZero() {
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
				s.alarms.deadlines[sendSlot] = s.stats.start.Add(time.Second)
			}
			stop := stopSendingFrame{streamID: st.id, ietfErrorCode: 0x10c}.quicFrame()
			challenge := pathChallengeFrame{dataBuffer: pathFrameBuffer([]byte("12345678"))}.quicFrame()
			recv := []quicFrame{challenge, stop}
			if first {
				recv[0], recv[1] = stop, challenge
			}
			if err := s.receiveTestFrames(t, 1, recv...); err != nil || len(s.writer.pending) != 1 {
				t.Fatal("missing response", err)
			}
			_, frames := readApplicationFrames(t, s, <-s.writer.pending)
			if len(frames) < 4 || frames[0].typ != framePadding {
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
			if response.typ != framePathResponse || response.pathResponseFrame.dataBuffer != challenge.pathChallengeFrame.dataBuffer ||
				frames[0].typ != frameAck || largestAcked(frames[0].ackFrame) != 1 {
				t.Fatal("incorrect ACK or PATH_RESPONSE order", first, frames)
			}
			// A paced decoder write stays buffered. The reset can still be
			// appended to a packet carrying an ACK.
			if paced {
				if len(frames) != 2 || decoder.BufferedDataBytes() != 2 || s.alarms.deadlines[sendSlot].IsZero() {
					t.Fatal("lost paced decoder write", frames)
				}
			} else if len(frames) != 3 || frames[1].typ != frameStream || frames[1].streamFrame.streamID != decoder.id || string(frames[1].streamFrame.dataBuffer) != "\x03\x80" {
				t.Fatal("missing decoder stream before reset", frames)
			}
			reset := frames[len(frames)-1]
			if reset.typ != frameRSTStream || reset.rstStreamFrame.streamID != st.id ||
				reset.rstStreamFrame.ietfErrorCode != stop.stopSendingFrame.ietfErrorCode || reset.rstStreamFrame.byteOffset != 0 ||
				s.controlFrameManager.hasBufferedFrames() {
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
		s.GetNextOutgoingBidirectionalStreamID()
		st.finSent = true
		st.closeWriteSide()
		if paced {
			s.alarms.deadlines[sendSlot] = s.stats.start.Add(time.Second)
		}
		// Keep exactly half the receive window available. A reset with
		// one more byte triggers MAX_DATA, an empty reset does not.
		fc := &s.flowController
		fc.bytesConsumed = fc.receiveWindowSize / 2
		fc.highestReceivedByteOffset = fc.bytesConsumed
		cancelled, notified, bundled := false, false, false
		if late {
			st.frameHandler().CloseReadSide()
		} else {
			st.SetClientStream(&testClientStream{Stream: st,
				reset:     func() { cancelled = !st.rstReceived && !st.readSideClosed },
				closeRead: func() { notified = st.readSideClosed && st.rstReceived },
			})
		}
		s.application = &bundleApplication{write: func() {
			bundled = true
			if cancelled {
				decoder.WriteOrBufferData([]byte{3, 0x40}, false)
				if err := decoder.session.err; err != nil {
					t.Fatal(err)
				}
			}
		}}
		reset := rstStreamFrame{streamID: st.id, ietfErrorCode: 0x10c, byteOffset: offset}.quicFrame()
		challenge := pathChallengeFrame{dataBuffer: pathFrameBuffer([]byte("12345678"))}.quicFrame()
		recv := []quicFrame{challenge, reset}
		if first {
			recv[0], recv[1] = reset, challenge
		}
		if err := s.receiveTestFrames(t, 1, recv...); err != nil || len(s.writer.pending) != 1 {
			t.Fatal("missing response", mask, err)
		}
		_, frames := readApplicationFrames(t, s, <-s.writer.pending)
		if cancelled == late || notified == late || bundled != (offset != 0) ||
			s.controlFrameManager.hasBufferedFrames() || len(frames) < 2 || frames[0].typ != framePadding {
			t.Fatal("stream reset or control write state", mask, cancelled, notified, bundled, frames)
		}
		frames = frames[1:]
		reply := 0
		if first {
			reply = len(frames) - 1
		}
		if frames[reply].typ != framePathResponse || frames[reply].pathResponseFrame.dataBuffer != challenge.pathChallengeFrame.dataBuffer {
			t.Fatal("PATH_RESPONSE out of order", mask, frames)
		}
		frames = append(frames[:reply], frames[reply+1:]...)
		if offset == 0 {
			if len(frames) != 0 {
				t.Fatal("unexpected window update at threshold", mask, frames)
			}
			continue
		}
		if len(frames) < 2 || frames[0].typ != frameAck || largestAcked(frames[0].ackFrame) != 1 ||
			frames[len(frames)-1].typ != frameWindowUpdate || frames[len(frames)-1].windowUpdateFrame.streamID != getInvalidStreamID() || frames[len(frames)-1].windowUpdateFrame.maxData != fc.receiveWindowSize+fc.bytesConsumed {
			t.Fatal("missing ACK or MAX_DATA", mask, frames)
		}
		if !late && !paced {
			if len(frames) != 3 || frames[1].typ != frameStream || frames[1].streamFrame.streamID != decoder.id || string(frames[1].streamFrame.dataBuffer) != "\x03\x40" {
				t.Fatal("missing decoder cancellation before MAX_DATA", mask, frames)
			}
		} else if len(frames) != 2 || !late && decoder.BufferedDataBytes() != 2 {
			t.Fatal("unexpected decoder state", mask, frames)
		}
	}
}

func TestUnknownPendingStream(t *testing.T) {
	for _, fin := range []bool{true, false} {
		s := activeTestSession(t)
		v := &pendingStreamVisitor{}
		s.application = v
		body := streamFrame{streamID: 3, dataLength: 1, dataBuffer: []byte{0x21}, fin: fin}.quicFrame()
		if err := s.receiveTestFrames(t, 1, body); err != nil {
			t.Fatal(err)
		}
		if v.stream == nil || !v.stream.sequencer.ignoreReadData || v.stream.sequencer.numBytesConsumed() != 1 || v.calls != 0 {
			t.Fatal("type", v.streamType)
		}
		if err := s.receiveTestFrames(t, 2, body); err != nil {
			t.Fatal(err)
		}
		f, ok := s.controlFrameManager.nextFrame()
		if !ok || f.typ != frameStopSending || f.stopSendingFrame.streamID != 3 || f.stopSendingFrame.ietfErrorCode != 0x103 || s.controlFrameManager.controlFrames.Size() != 1 {
			t.Fatal("missing STOP_SENDING", f)
		}
		if !fin {
			if !s.pendingStreamMap.Contains(3) || len(s.streamMap) != 0 || len(s.locallyClosedStreamsHighestOffset) != 0 {
				t.Fatal("closed pending stream too early")
			}
			if err := s.receiveTestFrames(t, 3, streamFrame{streamID: 3, offset: 1, dataLength: 9, dataBuffer: []byte("discarded"), fin: true}.quicFrame()); err != nil {
				t.Fatal(err)
			}
			if v.stream.flowController.bytesConsumed != 10 || s.flowController.bytesConsumed != 10 {
				t.Fatal("window", v.stream.flowController.bytesConsumed, s.flowController.bytesConsumed)
			}
		}
		if !s.pendingStreamMap.Empty() || len(s.streamMap) != 0 || len(s.locallyClosedStreamsHighestOffset) != 0 {
			t.Fatal("pending stream retained")
		}
	}
}

func TestNetworkTimeouts(t *testing.T) {
	newHandshake := func() *Session {
		s := activeTestSession(t)
		s.cryptoStream.state = handshakeStart
		s.idleTimeoutConnectionCloseBehavior = sendConnectionClosePacket
		s.setNetworkTimeouts(s.config().maxTimeBeforeCryptoHandshake, s.config().maxIdleTimeBeforeCryptoHandshake)
		s.undecryptablePackets = []undecryptablePacket{{encryptionLevel: handshake, packet: []byte{1, 2}}}
		return s
	}
	newEstablished := func() *Session {
		s := activeTestSession(t)
		s.setNetworkTimeouts(infiniteDuration, s.config().idleNetworkTimeout())
		s.idleTimeoutConnectionCloseBehavior = silentClose
		return s
	}
	s := newHandshake()
	check := func(now time.Time, code QuicErrorCode, silent bool, detail string) {
		t.Helper()
		s.writer = newChromiumPacketWriter(nil)
		s.idleNetworkDetector.setAlarm()
		s.setTestTime(now)
		s.alarms.fireAlarms()
		err := s.err
		var e *ConnectionError
		if !errors.As(err, &e) || !e.Timeout() || e.Temporary() || s.writer.finalWrite == silent || e.internal != code || e.Reason != detail {
			t.Fatalf("timeout %v silent %v", err, !s.writer.finalWrite)
		}
	}
	check(s.idleNetworkDetector.startTime.Add(10*time.Second), qNetworkIdleTimeout, false, "No recent network activity after 10s. Timeout:4s num_undecryptable_packets: 1 {[ENCRYPTION_HANDSHAKE, 2]}")
	s = newHandshake()
	s.idleNetworkDetector.onPacketReceived(s.stats.start.Add(7 * time.Second))
	check(s.stats.start.Add(10*time.Second+time.Microsecond), qHandshakeTimeout, false, "Handshake timeout expired after 10000001us. Timeout:10s num_undecryptable_packets: 1 {[ENCRYPTION_HANDSHAKE, 2]}")
	s = newEstablished()
	now := s.idleNetworkDetector.timeOfLastReceivedPacket.Add(29 * time.Second)
	detail := "No recent network activity after 29s. Timeout:29s"
	check(now, qNetworkIdleTimeout, true, detail)
	s = newEstablished()
	now = s.idleNetworkDetector.timeOfLastReceivedPacket.Add(29 * time.Second)
	s.sentPacketManager.consecutivePTOCount = 1
	check(now, qNetworkIdleTimeout, false, detail)
	s = newEstablished()
	now = s.idleNetworkDetector.timeOfLastReceivedPacket.Add(29 * time.Second)
	st := s.createStream(0)
	st.creationTime = now.Add(-50 * time.Millisecond)
	check(now, qNetworkIdleTimeout, false, detail+", num_active_streams: 1, num_pending_streams: 0, num_outgoing_draining_streams: 0 {0:50ms;0,0,0,0;0,0}")
}

func TestPingAlarmWithActiveStream(t *testing.T) {
	s := activeTestSession(t)
	s.createStream(0)
	const interval = 4 * time.Second
	s.SetKeepAlivePingTimeout(interval)
	s.setTestTime(s.idleNetworkDetector.timeOfLastReceivedPacket)
	s.setPingAlarm()
	if delay := s.pingManager.alarm.deadline().Sub(s.idleNetworkDetector.timeOfLastReceivedPacket); delay != interval {
		t.Fatalf("keep-alive after %s, want %s", delay, interval)
	}
	w := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = w
	s.alarms.deadlines[retransmissionSlot] = s.pingManager.alarm.deadline().Add(time.Second)
	s.setTestTime(s.pingManager.alarm.deadline())
	s.alarms.fireAlarms()
	if s.err != nil || len(w.pending) != 0 {
		t.Fatal("keep-alive while retransmitting", s.err)
	}
	s.alarms.deadlines[retransmissionSlot] = time.Time{}
	s.setTestTime(s.idleNetworkDetector.timeOfLastReceivedPacket)
	s.setPingAlarm()
	s.setTestTime(s.pingManager.alarm.deadline())
	s.alarms.fireAlarms()
	if s.err != nil || len(w.pending) != 1 || s.stats.pingFramesSent != 1 {
		t.Fatal("missing keep-alive", s.err)
	}
}

func TestCoalescedWriteRetryStatus(t *testing.T) {
	// A fully sealed packet larger than the creator's current limit
	// forces both attempts to fail. v154 sets error_code, not status.
	s := activeTestSession(t)
	size := s.MaxPacketLength() + 1
	var b serializedPacket
	b.packetNumber, b.packetNumberLength = 1, 1
	b.encryptionLevel, b.fate = application, coalescePacket
	b.encryptedBuffer = make([]byte, size)
	b.hasAckECN = true
	b.transmissionType, b.bytesNotRetransmitted = lossRetransmission, uint64(size+1)
	if !s.writePacket(&b) || s.err != nil {
		t.Fatal(s.err)
	}
	stats := s.stats
	if s.coalescedPacket.length != 0 || !s.bufferedPackets.Empty() || s.writeErrorOccurred ||
		stats.packetsSent != 1 || stats.bytesSent != uint64(size) || stats.numAckFramesSentWithECN != 1 ||
		stats.packetsRetransmitted != 1 || stats.bytesRetransmitted != 0 {
		t.Fatal("incorrect accounting after a second coalescing failure", stats)
	}
}

func TestCoalescedWriteFlushError(t *testing.T) {
	s := activeTestSession(t)
	var b serializedPacket
	b.packetNumber, b.packetNumberLength = 1, 1
	b.encryptionLevel, b.fate = application, coalescePacket
	b.encryptedBuffer = make([]byte, 40)
	if !s.coalescedPacket.maybeCoalescePacket(&b, uint16(s.MaxPacketLength())) {
		t.Fatal("initial coalescing failed")
	}
	// A second packet at this level needs a flush. The pending frame
	// makes SerializeCoalescedPacket fail before a retry is possible.
	s.packetCreator.queuedFrames = []quicFrame{pingFrame{}.quicFrame()}
	var close *ConnectionError
	s.writer = newChromiumPacketWriter(nil)
	if s.writePacket(&b) || !errors.As(s.err, &close) || close.internal != qFailedToSerializePacket || s.writer.finalWrite {
		t.Fatal("missing serialization error", s.err)
	}
	if s.stats.packetsSent != 0 || s.stats.bytesSent != 0 || !s.bufferedPackets.Empty() {
		t.Fatal("accounted a failed write")
	}
}

func TestBufferedWriteOwnsCiphertext(t *testing.T) {
	s := activeTestSession(t)
	var b serializedPacket
	b.packetNumber, b.packetNumberLength = 1, 1
	b.encryptionLevel, b.fate = application, sendToWriter
	b.encryptedBuffer = []byte("first")
	if !s.writePacket(&b) || s.err != nil {
		t.Fatal(s.err)
	}
	first := b.encryptedBuffer
	b.packetNumber, b.fate = 2, bufferPacket
	b.encryptedBuffer = []byte("second")
	if !s.writePacket(&b) || s.err != nil {
		t.Fatal(s.err)
	}
	first[0], b.encryptedBuffer[0] = 'X', 'Y'
	if s.bufferedPackets.Size() != 2 || s.coalescedPacket.length != 0 {
		t.Fatal("buffered ciphertext still belongs to the flusher")
	}

	// As in WriteQueuedPackets, drain datagrams while the batch writer
	// accepts them. A nested OnCanWrite cannot flush the outer batch.
	w := &chromiumPacketWriter{pending: make(chan []byte, 2)}
	s.writer = w
	defer w.releaseBatch()
	outer := s.scopedPacketFlusher()
	w.writePacket([]byte("earlier"))
	s.writeIfNotBlocked()
	if w.isWriteBlocked() || !s.bufferedPackets.Empty() || len(w.pending) != 0 {
		t.Fatal("nested OnCanWrite must drain the queue without flushing")
	}
	outer.flush()
	if len(w.pending) != 1 || string(<-w.pending) != "earlier" || w.batch == nil ||
		w.batch.count != 3 || string(w.batch.packet(1)) != "first" || string(w.batch.packet(2)) != "second" {
		t.Fatal("buffered ciphertext was overwritten or reordered")
	}
	s.bufferedPackets.PushBack([]byte("third"))
	s.writeIfNotBlocked()
	if len(w.pending) != 0 || s.bufferedPackets.Size() != 1 {
		t.Fatal("wrote while the writer was blocked")
	}
	w.onWriteComplete(datagramWrite{})
	s.writeIfNotBlocked()
	if len(w.pending) != 1 || string(<-w.pending) != "third" || !s.bufferedPackets.Empty() {
		t.Fatal("pending packet did not resume")
	}
}
