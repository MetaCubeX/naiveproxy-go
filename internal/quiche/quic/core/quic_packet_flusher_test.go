package core

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"
)

// Keep the outer scope in the fixture to inspect the resulting datagram
// before a blocking socket worker would take ownership.
func (conn *quicConnection) captureOnCanWrite(now time.Time) []byte {
	f := conn.scopedPacketFlusher(nil, now)
	conn.onCanWrite(now)
	return f.flush()
}

func TestStreamHeaderAndBody(t *testing.T) {
	t.Run("one packet at a time", func(t *testing.T) { testStreamHeaderAndBody(t, false) })
	t.Run("one ConsumeData call", func(t *testing.T) { testStreamHeaderAndBody(t, true) })
}

func testStreamHeaderAndBody(t *testing.T, batch bool) {
	s := activeTestSession(t)
	s.packetCreator.serverConnectionID = "abcdefgh"
	s.framer.encrypter[application] = creatorKeys(t)
	st := s.createStream(0)
	header := []byte{0, 1, 2, 3}
	body := make([]byte, 3455)
	for i := range body {
		body[i] = byte(len(header) + i)
	}

	if batch {
		s.writer = &chromiumPacketWriter{}
		defer s.writer.releaseBatch()
	}
	buf := make([]byte, maxOutgoingPacketSize)
	now := s.stats.start
	outer := s.scopedPacketFlusher(buf, now)
	inner := s.ScopedPacketFlusher()
	// The upstream packet creator fixture takes an arbitrary four-byte
	// prefix followed by 3455 bytes, independent of HTTP/3 frame encoding.
	if n, _ := st.writeMemSlices([][]byte{header}, false, false); s.err != nil || n != uint64(len(header)) {
		t.Fatal(n, s.err)
	}
	st.WriteOrBufferData(body, true)
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	header[0]++
	body[0]++
	inner()
	if !s.packetCreator.flusherAttached || batch && s.writer.isWriteBlocked() {
		t.Fatal("inner flush released outer packet")
	}
	first := outer.flush()
	if s.err != nil {
		t.Fatal(s.err)
	}
	var packets [][]byte
	if batch {
		// Retire the first two packets inside ConsumeData. The enclosing
		// flusher still owns the last packet, including its FIN.
		b := s.writer.batch
		if b == nil || b.count != 2 || s.hasStreamWrites() {
			t.Fatal("ConsumeData did not fill the available writer in one call")
		}
		packets = [][]byte{b.packet(0), b.packet(1), first}
	}
	// The same request was passed directly to the pinned packet creator:
	// G 0 1250 1 0 0 -1 2 0 0 4 0 16777216 0 4 3455 1 16777216
	for i, want := range []string{
		"1246.cc60b1f02240533281b33fdd35eb071990a6e38f84fbfb34717a926e9cd66994",
		"1250.33c0af033ce60230393e6e635def98b381e1330cb4fd30b4d3f4f326ce14ae4e",
		"1051.adaba9f281874dd1215050dca9a65fe072cf8a2217a14c0dc1040737db5b0c82",
	} {
		wire := first
		if batch {
			wire = packets[i]
		} else {
			if i != 0 {
				s.alarms.fireAlarms(now)
				if s.err != nil {
					t.Fatal(s.err)
				}
				wire = s.quicConnection.captureOnCanWrite(now)
				if s.err != nil {
					t.Fatal(s.err)
				}
			}
			if s.writeBlockedStreams.isStreamBlocked(st.id) != (i < 2) {
				t.Fatal("incorrect write-blocked state", i)
			}
		}
		if got := fmt.Sprintf("%d.%x", len(wire), sha256.Sum256(wire)); got != want {
			t.Fatalf("packet %d: got %s want %s", i, got, want)
		}
	}
	if !st.finOutstanding || !st.finSent || st.BufferedDataBytes() != 0 || s.hasStreamWrites() {
		t.Fatal("write not consumed")
	}
	if err := s.onAckFrame(application, 1, &ackFrame{largestAcked: 3, packets: packetNumberQueue{{1, 4}}}, now.Add(time.Millisecond), now.Add(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if st.isWaitingForAcks() || st.sendBuffer.size() != 0 || st.sendBuffer.streamBytesOutstanding != 0 {
		t.Fatal("coalesced spans or FIN left unacked")
	}
}

// ProcessUdpPacket calls WriteIfNotBlocked before its outer flusher
// releases the datagram. A worker may begin reading on the first send.
func TestReceiveFlushOwnsStreamBatch(t *testing.T) {
	s := activeTestSession(t)
	w := &chromiumPacketWriter{pending: make(chan []byte, 2)}
	defer w.releaseBatch()
	stream := s.createStream(0)
	body := bytes.Repeat([]byte("abc"), 1000)
	stream.WriteOrBufferData(body, true)
	if err := stream.session.err; err != nil {
		t.Fatal(err)
	}
	s.writer = w
	now := s.stats.start
	receive := s.scopedPacketFlusher(nil, now)
	s.maybeSendInResponseToPacket(now)
	if s.err != nil {
		t.Fatal(s.err)
	}
	if w.isWriteBlocked() || len(w.pending) != 0 {
		t.Fatal("nested OnCanWrite submitted before ProcessUdpPacket finished")
	}
	receive.finishReceive()
	if s.err != nil {
		t.Fatal(s.err)
	}
	if !w.isWriteBlocked() || len(w.pending) != 1 || w.batch == nil || w.batch.count != 3 {
		t.Fatal("the outer flusher must submit all three packets once")
	}
	var got []byte
	for i := 0; i < w.batch.count; i++ {
		header, frames := readApplicationFrames(t, s, w.batch.packet(i))
		if header.packetNumber != uint64(i+1) || len(frames) != 1 || frames[0].typ != frameStream || frames[0].offset != uint64(len(got)) || frames[0].fin != (i == 2) {
			t.Fatal("stream batch order", i)
		}
		got = append(got, frames[0].data...)
	}
	if !bytes.Equal(got, body) {
		t.Fatal("stream batch payload changed")
	}
}

// Pacing stalls ConsumeData between two packets. The first datagram
// stays in the writer's scratch space until ProcessUdpPacket returns.
func TestReceiveFlushOnPacingLimit(t *testing.T) {
	s := activeTestSession(t)
	w := &chromiumPacketWriter{pending: make(chan []byte, 2)}
	defer w.releaseBatch()
	m := s.sentPacketManager
	m.rttStats.smoothedRTT = 100 * time.Millisecond
	m.sendAlgorithm.congestionWindow = minCongestionWindow
	m.pacingSender.setBurstTokens(0)
	stream := s.createStream(0)
	body := bytes.Repeat([]byte("abc"), 700)
	stream.WriteOrBufferData(body, true)
	if err := stream.session.err; err != nil {
		t.Fatal(err)
	}
	s.writer = w
	now := s.stats.start
	outer := s.scopedPacketFlusher(nil, now)
	s.maybeSendInResponseToPacket(now)
	if s.err != nil {
		t.Fatal(s.err)
	}
	if !s.sendAlarm().isSet() || len(w.pending) != 0 || w.batch != nil ||
		s.packetCreator.hasPendingFrames() || s.flusher.packet == nil {
		t.Fatal("a pacing check must not allocate a batch or submit the datagram")
	}
	outer.finishReceive()
	if s.err != nil || len(w.pending) != 1 {
		t.Fatal("lost staged packet at the pacing limit", s.err)
	}
	first := <-w.pending
	_, frames := readApplicationFrames(t, s, first)
	if len(frames) != 1 || frames[0].typ != frameStream || frames[0].offset != 0 || frames[0].fin ||
		!bytes.HasPrefix(body, frames[0].data) {
		t.Fatal("incorrect first fragment")
	}
	n := len(frames[0].data)
	if err := w.onWriteComplete(datagramWrite{n: len(first)}); err != nil {
		t.Fatal(err)
	}
	now = s.sendAlarm().deadline()
	s.sendAlarm().cancel()
	s.onSendAlarm(now)
	if s.err != nil || len(w.pending) != 1 {
		t.Fatal("write did not resume", s.err)
	}
	_, frames = readApplicationFrames(t, s, <-w.pending)
	if len(frames) != 1 || frames[0].typ != frameStream || frames[0].offset != uint64(n) ||
		!frames[0].fin || !bytes.Equal(body[n:], frames[0].data) || s.hasStreamWrites() {
		t.Fatal("incorrect final fragment")
	}
}

type bundleApplication struct {
	ClientApplication
	write func()
}

func (*bundleApplication) cancelStreamCallbacks() {}

func (a *bundleApplication) MaybeBundleOpportunistically() {
	if write := a.write; write != nil {
		a.write = nil
		write()
	}
}

func decoderWriteSession(t *testing.T) (*Session, *Stream, *Stream) {
	t.Helper()
	s := activeTestSession(t)
	writer := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = writer
	decoder := newStream(6, s, true)
	s.activateStream(decoder)
	st := s.createStream(0)
	s.application = &bundleApplication{write: func() {
		flush := decoder.ScopedPacketFlusher()
		defer flush()
		for _, fragment := range [][]byte{{3}, {0x80}} {
			decoder.WriteOrBufferData(fragment, false)
			if err := decoder.session.err; err != nil {
				t.Fatal(err)
			}
		}
	}}
	return s, decoder, st
}

func decoderPacket(t *testing.T, s *Session, alarm bool) []quicFrame {
	t.Helper()
	writer := s.writer
	if alarm {
		s.onAckAlarm(s.stats.start)
	} else {
		s.writeIfNotBlocked(s.stats.start)
	}
	if s.err != nil || len(writer.pending) != 1 {
		t.Fatal("missing datagram", s.err)
	}
	wire := <-writer.pending
	_, frames := readApplicationFrames(t, s, wire)
	if err := writer.onWriteComplete(datagramWrite{n: len(wire)}); err != nil {
		t.Fatal(err)
	}
	return frames
}

func TestDecoderWritePreservesFlowWindow(t *testing.T) {
	s, decoder, st := decoderWriteSession(t)
	decoder.flowController.sendWindowOffset = 1
	st.WriteOrBufferData([]byte("outer"), false)
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	frames := decoderPacket(t, s, false)
	if len(frames) != 3 || frames[0].id != 6 || string(frames[0].data) != "\x03" ||
		frames[1].typ != frameBlocked || frames[1].offset != 1 || frames[1].id != 6 ||
		frames[2].id != st.id || string(frames[2].data) != "outer" || decoder.BufferedDataBytes() != 1 {
		t.Fatal("decoder flow control", frames)
	}
	if !decoder.flowController.updateSendWindowOffset(32) {
		t.Fatal("decoder window not blocked")
	}
	s.markConnectionLevelWriteBlocked(decoder.id)
	frames = decoderPacket(t, s, false)
	if len(frames) != 1 || frames[0].id != decoder.id || frames[0].offset != 1 || string(frames[0].data) != "\x80" ||
		decoder.BufferedDataBytes() != 0 || s.flowController.bytesSent != 7 {
		t.Fatal("decoder failed to resume", frames)
	}
}

func TestControlFrameAfterFullBatch(t *testing.T) {
	s := activeTestSession(t)
	w := &chromiumPacketWriter{delegate: s, pending: make(chan []byte, 2)}
	defer w.releaseBatch()
	s.writer = w
	outer := s.scopedPacketFlusher(nil, s.stats.start)
	for i := 0; i < maxPacketsPerBatch-1; i++ {
		w.appendPacket([]byte{byte(i)})
	}
	if !s.packetCreator.addFrame(quicFrame{typ: framePadding, value: ^uint64(0)}, notRetransmission) {
		t.Fatal("padding")
	}
	s.controlFrameManager.writeOrBufferWindowUpdate(4, 100)
	s.writeIfNotBlocked(s.stats.start)
	outer.close()
	if len(w.pending) != 1 || w.batch == nil || w.batch.count != maxPacketsPerBatch || !s.controlFrameManager.hasBufferedFrames() {
		t.Fatal("MAX_STREAM_DATA should wait for the next batch", s.err)
	}
	<-w.pending
	if err := w.onWriteComplete(datagramWrite{}); err != nil {
		t.Fatal(err)
	}
	if len(w.pending) != 1 || w.batch != nil || s.controlFrameManager.hasBufferedFrames() {
		t.Fatal("write completion did not resume MAX_STREAM_DATA", s.err)
	}
	_, frames := readApplicationFrames(t, s, <-w.pending)
	if len(frames) != 1 || frames[0].typ != frameWindowUpdate || frames[0].id != 4 || frames[0].offset != 100 {
		t.Fatal("unexpected frames", frames)
	}
	if err := w.onWriteComplete(datagramWrite{}); err != nil || len(w.pending) != 0 {
		t.Fatal("duplicate MAX_STREAM_DATA", err)
	}
}

func TestNestedControlFrameBundlesDecoderStream(t *testing.T) {
	s, decoder, _ := decoderWriteSession(t)
	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	defer f.clear()
	p := &s.packetCreator
	s.controlFrameManager.writeOrBufferWindowUpdate(4, 100)
	if p == nil || len(p.queuedFrames) != 2 || p.queuedFrames[0].typ != frameStream || p.queuedFrames[0].id != decoder.id ||
		p.queuedFrames[1].typ != frameWindowUpdate || p.queuedFrames[1].id != 4 || p.queuedFrames[1].offset != 100 {
		t.Fatalf("expected decoder instructions before MAX_STREAM_DATA, got %+v", p.queuedFrames)
	}
}

func TestOpportunisticDecoderWrite(t *testing.T) {
	for _, trigger := range []string{"stream", "ack", "control", "stream-with-ack"} {
		t.Run(trigger, func(t *testing.T) {
			s, decoder, st := decoderWriteSession(t)
			hasAck := trigger == "ack" || trigger == "stream-with-ack"
			if hasAck {
				m := &s.uberReceivedPacketManager.receivedPacketManagers[applicationData]
				m.recordPacketReceived(&packetHeader{packetNumber: 23}, s.stats.start)
				m.ackTimeout = s.stats.start
				if trigger == "stream-with-ack" {
					m.ackTimeout = s.stats.start.Add(time.Millisecond)
				}
			}
			if trigger == "stream" || trigger == "stream-with-ack" {
				st.WriteOrBufferData([]byte("outer"), false)
				if err := st.session.err; err != nil {
					t.Fatal(err)
				}
			}
			if trigger == "control" {
				s.controlFrameManager.writeOrBufferMaxStreams(42, false)
			}
			frames := decoderPacket(t, s, trigger == "ack")
			if hasAck {
				if len(frames) == 0 || frames[0].typ != frameAck || !s.uberReceivedPacketManager.getEarliestAckTimeout().IsZero() {
					t.Fatalf("ACK not bundled before decoder: %+v", frames)
				}
				frames = frames[1:]
			}
			if len(frames) == 0 || frames[0].typ != frameStream || frames[0].id != decoder.id || string(frames[0].data) != "\x03\x80" {
				t.Fatalf("decoder not written in outer packet: %+v", frames)
			}
			switch trigger {
			case "ack":
				if len(frames) != 1 {
					t.Fatal("unexpected frames after decoder", frames)
				}
			case "control":
				if len(frames) != 2 || frames[1].typ != frameMaxStreams || frames[1].unidirectional {
					t.Fatal("control frame not bundled", frames)
				}
			default:
				if len(frames) != 2 || frames[1].id != st.id || string(frames[1].data) != "outer" {
					t.Fatal("outer data not bundled", frames)
				}
			}
			if s.hasStreamWrites() || decoder.HasBufferedData() || s.packetCreator.flusherAttached {
				t.Fatal("incomplete nested write")
			}
		})
	}
}

func TestPacketFlushScopeAndPriority(t *testing.T) {
	s := activeTestSession(t)
	one := s.createStream(s.ietfStreamIDManager.getNextOutgoingBidirectionalStreamID())
	two := s.createStream(s.ietfStreamIDManager.getNextOutgoingBidirectionalStreamID())
	send := func(st *Stream, n int) {
		t.Helper()
		st.WriteOrBufferData(make([]byte, n), false)
		if err := st.session.err; err != nil {
			t.Fatal(err)
		}
	}
	now := s.stats.start
	w := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = w
	defer w.releaseBatch()
	readFrames := func(wire []byte) []quicFrame {
		t.Helper()
		header, packet := readApplicationFrames(t, s, wire)
		// Keep the congestion window open while testing stream priority.
		pn := header.packetNumber
		// The synchronous writes use the real clock. Keep the simulated ACK
		// after its packet even if the test was descheduled before the write.
		sent := s.sentPacketManager.unackedPackets.getTransmissionInfo(pn).sentTime
		now = later(now, sent).Add(time.Millisecond)
		if err := s.onAckFrame(application, pn, &ackFrame{largestAcked: pn, packets: packetNumberQueue{{pn, pn + 1}}}, now, now); err != nil {
			t.Fatal(err)
		}
		var frames []quicFrame
		for _, frame := range packet {
			if frame.typ == frameStream {
				frames = append(frames, frame)
			}
		}
		return frames
	}
	readSingle := func() []quicFrame {
		t.Helper()
		if len(w.pending) != 1 || w.batch != nil {
			t.Fatal("expected one synchronous packet")
		}
		wire := <-w.pending
		frames := readFrames(wire)
		if err := w.onWriteComplete(datagramWrite{n: len(wire)}); err != nil {
			t.Fatal(err)
		}
		return frames
	}
	// Distinct synchronous writes flush separately.
	for _, st := range []*Stream{one, two} {
		send(st, 10)
		if frames := readSingle(); len(frames) != 1 || frames[0].id != st.id {
			t.Fatalf("independent writes: %+v", frames)
		}
	}
	done := s.ScopedPacketFlusher()
	send(two, 6)
	send(one, 9)
	done()
	if frames := readSingle(); len(frames) != 2 || frames[0].id != two.id || frames[1].id != one.id {
		t.Fatalf("one scope: %+v", frames)
	}

	// The 16000-byte priority batch matters only when a write is blocked
	// and requeued. A single active ConsumeData can exceed that threshold.
	w.forceWriteBlocked = true
	send(one, 36000)
	send(two, 7)
	w.forceWriteBlocked = false
	m := s.sentPacketManager
	m.sendAlgorithm.congestionWindow = uint64(15 * s.maxPacketLength())
	m.pacingSender.setBurstTokens(15)
	s.writeIfNotBlocked(now)
	if s.err != nil {
		t.Fatal(s.err)
	}
	if len(w.pending) != 1 || w.batch == nil || w.batch.count != 15 {
		t.Fatal("expected 15 packets before exhausting the send window")
	}
	<-w.pending
	for i := 0; i < 15; i++ {
		if frames := readFrames(w.batch.packet(i)); len(frames) != 1 || frames[0].id != one.id {
			t.Fatalf("interleaved active write at %d", i)
		}
	}
	if !one.HasBufferedData() || s.writeBlockedStreams.bytesLeftForBatchWrite[one.priority.Urgency] != 0 {
		t.Fatal("priority accounting")
	}
	if err := w.onWriteComplete(datagramWrite{n: len(w.packet)}); err != nil {
		t.Fatal(err)
	}
	s.writer = nil
	if frames := pendingApplicationFrames(t, s, 1250, now); len(frames) != 2 || frames[0].id != two.id || frames[1].id != one.id {
		t.Fatal("did not yield after congestion block")
	}
	one.ResetWithError(resetErrorFromIETF(0x10c))
	for _, frame := range pendingApplicationFrames(t, s, 1250, now) {
		if frame.typ == frameStream {
			t.Fatal("reset resumed a partial write")
		}
	}
	if s.hasStreamWrites() {
		t.Fatal("reset left stream on blocked list")
	}
}

func writtenStreamData(t *testing.T, s *Session, f quicFrame) string {
	t.Helper()
	if f.typ != frameStream || f.data != nil {
		t.Fatal("expected a STREAM frame backed by the send buffer")
	}
	w := newWriter(make([]byte, f.dataLength))
	if s.writeStreamData(f.id, f.offset, uint64(f.dataLength), &w) != writeSuccess {
		t.Fatal("missing stream data")
	}
	return string(w.Data())
}

func TestFlowBlockedBody(t *testing.T) {
	for _, sessionBlocked := range []bool{false, true} {
		s := activeTestSession(t)
		st := s.createTestSpdyStream(0)
		window := &st.flowController
		if sessionBlocked {
			window = &s.flowController
		}
		window.sendWindowOffset = 1
		st.WriteOrBufferBody([]byte("body"), true)
		if err := st.session.err; err != nil {
			t.Fatal(err)
		}
		frames := pendingApplicationFrames(t, s, 1250, s.stats.start)
		blockedID := st.id
		if sessionBlocked {
			blockedID = invalidStreamID
		}
		// With an active outer flusher, MaybeSendBlocked goes through
		// WriteBufferedFrames while the STREAM is still in this packet.
		if len(frames) != 2 || string(frames[0].data) != "\x00" || frames[0].fin || st.finSent || s.hasStreamWrites() ||
			frames[1].typ != frameBlocked || frames[1].id != blockedID || frames[1].offset != 1 || s.stats.blockedFramesSent != 1 {
			t.Fatalf("partial admission or premature FIN (%v): %+v", sessionBlocked, frames)
		}
		if !window.updateSendWindowOffset(12) {
			t.Fatal("window not blocked")
		}
		if !sessionBlocked {
			s.markConnectionLevelWriteBlocked(st.id)
		}
		frames = pendingApplicationFrames(t, s, 1250, s.stats.start)
		if len(frames) != 1 || string(frames[0].data) != "\x04body" || frames[0].offset != 1 || !frames[0].fin || !st.finSent || s.stats.blockedFramesSent != 1 {
			t.Fatal("pending write did not resume", sessionBlocked)
		}
		if st.sendBuffer.streamBytesWritten != 6 || s.flowController.bytesSent != 6 || st.flowController.bytesSent != 6 {
			t.Fatal("flow delta")
		}
	}
}

// Exercise one connection flush with an optional coalescing limit. Inspect
// the plaintext at the receiving end, after packet protection and padding.
func pendingApplicationFrames(t *testing.T, s *Session, limit int, now time.Time) []quicFrame {
	t.Helper()
	f := s.scopedPacketFlusher(make([]byte, s.maxPacketLength()), now)
	if limit < s.maxPacketLength() && !s.packetCreator.setSoftMaxPacketLength(limit) {
		t.Fatal("failed to apply coalescing limit")
	}
	s.onCanWrite()
	wire := f.flush()
	if s.err != nil || len(wire) == 0 {
		t.Fatal("missing datagram", s.err)
	}
	if f.conn.flusher.buffer != nil || f.conn.packetCreator.queuedFrames != nil {
		t.Fatal("flusher retained the datagram")
	}
	_, frames := readApplicationFrames(t, s, wire)
	return frames
}

func readApplicationFrames(t *testing.T, s *Session, wire []byte) (packetHeader, []quicFrame) {
	t.Helper()
	k := testPeerFramer(s.framer)
	h, plain, tail := readPacket(t, k, wire)
	if h.getEncryptionLevel() != application || len(tail) != 0 {
		t.Fatal("expected a single application packet")
	}
	r := newReader(plain)
	var frames []quicFrame
	err := s.framer.collectIETFFrameData(&r, application, func(f quicFrame) error {
		frames = append(frames, f)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return h, frames
}

func TestPendingRetransmissionOrder(t *testing.T) {
	s := activeTestSession(t)
	frames := []quicFrame{
		{typ: frameStream, id: 8, dataLength: 1},
		{typ: frameStream, id: 0, dataLength: 1},
		{typ: frameStream, id: 4, dataLength: 1},
	}
	for _, f := range frames {
		st := s.createStream(f.id)
		st.sendBuffer.saveStreamData([]byte{byte(f.id)})
		st.sendBuffer.onStreamDataConsumed(1)
		s.onFrameLost(f)
	}
	s.onFrameLost(frames[0])
	lost := &s.streamsWithPendingRetransmission
	if lost.Size() != 3 || lost.Begin().Key() != 8 {
		t.Fatal("repeat loss changed queue")
	}
	if !s.onFrameAcked(frames[1], 0, s.stats.start, false) ||
		lost.Size() != 2 || lost.Begin().Next().Key() != 4 {
		t.Fatal("ack of middle entry disturbed queued retransmission")
	}
	if !s.onFrameAcked(frames[0], 0, s.stats.start, false) ||
		lost.Size() != 1 || lost.Begin().Key() != 4 {
		t.Fatal("ack of first entry left a suspended write")
	}
	packet := pendingApplicationFrames(t, s, 1250, s.stats.start)
	if len(packet) != 1 || packet[0].id != 4 || !lost.Empty() {
		t.Fatal("remaining loss was not retransmitted")
	}
}

func TestRetransmissionFastPath(t *testing.T) {
	s := activeTestSession(t)
	first, next := s.createStream(0), s.createStream(4)
	data := bytes.Repeat([]byte("abc"), 700)
	first.sendBuffer.saveStreamData(data)
	first.sendBuffer.onStreamDataConsumed(uint64(len(data)))
	first.finSent, first.finOutstanding, first.writeSideClosed = true, true, true
	s.onFrameLost(quicFrame{typ: frameStream, id: 0, dataLength: uint16(len(data)), fin: true})
	next.WriteOrBufferData([]byte("after"), false)
	if err := next.session.err; err != nil {
		t.Fatal(err)
	}
	s.writer = &chromiumPacketWriter{pending: make(chan []byte, 1)}
	defer s.writer.releaseBatch()
	s.writeIfNotBlocked(s.stats.start)
	if s.err != nil {
		t.Fatal(s.err)
	}
	b := s.writer.batch
	if b == nil || b.count != 3 || len(s.writer.pending) != 1 {
		t.Fatal("expected two retransmissions and a new write in one batch")
	}
	var recovered []byte
	for i := 0; i < b.count; i++ {
		_, frames := readApplicationFrames(t, s, b.packet(i))
		if len(frames) != 1 {
			t.Fatalf("packet %d: expected a separate packet", i)
		}
		f := frames[0]
		if i < 2 {
			if f.id != 0 || f.fin != (i == 1) || int(f.offset) != len(recovered) {
				t.Fatal("lost range", i)
			}
			recovered = append(recovered, f.data...)
		} else if f.id != 4 || string(f.data) != "after" {
			t.Fatal("missing new write")
		}
	}
	if !bytes.Equal(recovered, data) || first.hasPendingRetransmission() {
		t.Fatal("bad retransmission")
	}
}

func TestResetWithError(t *testing.T) {
	for _, acknowledged := range []bool{false, true} {
		s := activeTestSession(t)
		st := s.createStream(0)
		st.OnStreamFrame(quicFrame{typ: frameStream, fin: true, dataLength: 6, data: []byte("unread")})
		if err := st.session.err; err != nil {
			t.Fatal(err)
		}
		st.WriteOrBufferData([]byte("sent"), true)
		if err := st.session.err; err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		s.quicConnection.captureOnCanWrite(now)
		if s.err != nil {
			t.Fatal(s.err)
		}
		if acknowledged {
			if err := s.onAckFrame(application, 1, &ackFrame{largestAcked: 1, packets: packetNumberQueue{{1, 2}}}, now.Add(time.Millisecond), now.Add(time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if err := s.processFrame(application, quicFrame{typ: frameStopSending, id: 0, value: 0x102}, now); err != nil || st.rstSent {
				t.Fatal("peer STOP_SENDING reset acknowledged bytes", err)
			}
		}
		st.ResetWithError(resetErrorFromIETF(0x10c))
		st.ResetWithError(resetErrorFromIETF(0x10d))
		frames := s.controlFrameManager.testFrames()
		if len(frames) != 2 || frames[0].typ != frameStopSending || frames[1].typ != frameRSTStream || frames[1].offset != 4 || frames[0].value != 0x10c || frames[1].value != 0x10c {
			t.Fatalf("wrong reset pair %+v", frames)
		}
		if !st.readSideClosed || !st.writeSideClosed || !st.rstSent || !st.stopSendingSent || st.isWaitingForAcks() {
			t.Fatal("not closed")
		}
	}
}

// QuicStream::OnStreamReset only closes the read side in IETF QUIC.
// MaybeSendStopSending tests stop_sending_sent_, independently of
// rst_received_. A subsequent local ResetWithError sends one pair.
func TestLocalResetAfterPeerReset(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(s.ietfStreamIDManager.getNextOutgoingBidirectionalStreamID())
	now := s.stats.start.Add(time.Millisecond)
	peer := peerPacket(t, s, 1, quicFrame{typ: frameRSTStream, id: st.id, offset: 31, value: 0x10c})
	s.processUDPPacket(s.reader, peer, now, now)
	if s.err != nil {
		t.Fatal(s.err)
	}
	if !st.readSideClosed || st.writeSideClosed || !st.rstReceived || st.stopSendingSent || st.rstSent || s.controlFrameManager.willingToWrite() {
		t.Fatal("peer reset triggered a local reset")
	}
	st.WriteOrBufferData([]byte("still writable"), false)
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	st.ResetWithError(resetErrorFromIETF(0x10d))
	st.ResetWithError(resetErrorFromIETF(0x102))
	st.CancelRead(0x102)
	st.CancelWrite(0x102)
	wire := s.quicConnection.captureOnCanWrite(now)
	if s.err != nil || len(wire) == 0 {
		t.Fatal("missing reset pair", s.err)
	}
	k := testPeerFramer(s.framer)
	_, plain, tail := readPacket(t, k, wire)
	var control []quicFrame
	r := newReader(plain)
	err := s.framer.collectIETFFrameData(&r, application, func(f quicFrame) error {
		if f.typ != frameAck {
			control = append(control, f)
		}
		return nil
	})
	if err != nil || len(tail) != 0 || len(control) != 2 || control[0].typ != frameStopSending || control[1].typ != frameRSTStream || control[1].offset != 0 {
		t.Fatalf("wire reset pair: %+v, %v", control, err)
	}
	for _, f := range control {
		if f.value != 0x10d || f.id != st.id {
			t.Fatalf("wrong code or stream: %+v", f)
		}
	}
	extra := s.quicConnection.captureOnCanWrite(now)
	if s.err != nil || len(extra) != 0 || s.flowController.bytesConsumed != 31 || len(s.streamMap) != 0 {
		t.Fatalf("duplicate reset or retained flow credit: %d %d %v", len(extra), s.flowController.bytesConsumed, s.err)
	}
}

// WritePendingCryptoRetransmission processes each gap in the same
// ScopedPacketFlusher. Only the last packet at that level may trigger
// MaybeCoalescePacketOfHigherSpace when the scope is released.
func TestNoApplicationKeysNeededForSkippedRetransmissions(t *testing.T) {
	s := initialTestHandshaker(t).session
	writer := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = writer
	frames := []quicFrame{{typ: framePing}, {typ: frameStream, id: 4, dataLength: 8}}
	if !s.retransmitFrames(frames, ptoRetransmission, s.stats.start) || len(writer.pending) != 0 || s.err != nil {
		t.Fatal("a PING without a control ID or a deleted stream opened an application packet", s.err)
	}
}

func TestHandshakeAckFillsOpenApplicationPacket(t *testing.T) {
	s := activeTestSession(t)
	s.sentPacketManager.handshakeFinished = false
	s.cryptoStream.state = handshakeComplete
	s.handshakePacketSent = true
	s.framer.encrypter[handshake] = s.framer.encrypter[application]
	s.framer.decrypter[handshake] = s.framer.decrypter[application]
	s.writer = &chromiumPacketWriter{pending: make(chan []byte, 1)}
	data := []byte("handshake")
	b := &s.cryptoStream.substreams[handshakeData].sendBuffer
	b.saveStreamData(data)
	b.onStreamDataConsumed(uint64(len(data)))
	s.sentPacketManager.sendTestPacket(1, handshake, s.stats.start, 120, []quicFrame{{typ: frameCrypto, data: data, dataLength: uint16(len(data))}}, false)
	st := s.createStream(0)
	payload := []byte("stream")
	st.sendBuffer.saveStreamData(payload)
	st.sendBuffer.onStreamDataConsumed(uint64(len(payload)))
	s.sentPacketManager.sendTestPacket(2, application, s.stats.start, 120, []quicFrame{{typ: frameStream, id: st.id, data: payload, dataLength: uint16(len(payload))}}, false)
	s.packetCreator.packet.packetNumber = 2
	for _, space := range []packetNumberSpace{handshakeData, applicationData} {
		m := &s.uberReceivedPacketManager.receivedPacketManagers[space]
		m.recordPacketReceived(&packetHeader{packetNumber: uint64(space) + 23}, s.stats.start)
		m.ackTimeout = s.stats.start
	}
	f := s.scopedPacketFlusher(s.writer.buffer[:], s.stats.start)
	s.sendAllPendingAcks()
	if s.err != nil || len(s.writer.pending) != 0 || !f.conn.coalescedPacket.containsPacketOfEncryptionLevel(handshake) || f.conn.packetCreator.packet.encryptionLevel != application || !f.conn.packetCreator.packet.hasAck {
		t.Fatal("nested handshake retransmission should leave the application ACK open", s.err, len(s.writer.pending), &s.packetCreator)
	}
	f.close()
	if s.err != nil || len(s.writer.pending) != 1 {
		t.Fatal("expected one datagram", s.err, len(s.writer.pending))
	}
	k := testPeerFramer(s.framer)
	wire := <-s.writer.pending
	for _, level := range []encryptionLevel{handshake, application} {
		h, plain, tail := readPacket(t, k, wire)
		wire = tail
		r := newReader(plain)
		var frames []quicFrame
		err := s.framer.collectIETFFrameData(&r, level, func(frame quicFrame) error {
			if frame.typ != framePadding {
				frames = append(frames, frame)
			}
			return nil
		})
		typ, want := frameCrypto, data
		if level == application {
			typ, want = frameStream, payload
		}
		if err != nil || h.getEncryptionLevel() != level || len(frames) != 2 || frames[0].typ != frameAck || frames[1].typ != typ || string(frames[1].data) != string(want) {
			t.Fatal("wrong coalesced frame order", level, err, frames)
		}
	}
	if len(wire) != 0 || s.sentPacketManager.pendingTimerTransmissionCount != 0 || !s.uberReceivedPacketManager.getEarliestAckTimeout().IsZero() {
		t.Fatal("unconsumed ACK or retransmission")
	}
}

// QuicCoalescedPacket collects one packet of each level and serializes
// them by encryption level, even when the ACK was queued last.
func TestCoalesceHandshakeAndInitialAckAfterOneRTT(t *testing.T) {
	s := activeTestSession(t)
	s.sentPacketManager.handshakeFinished = false
	s.cryptoStream.state = handshakeComplete
	s.framer.encrypter[initial] = s.framer.encrypter[application]
	s.framer.encrypter[handshake] = s.framer.encrypter[application]
	k := testPeerFramer(s.framer)
	for _, level := range []encryptionLevel{initial, handshake, application} {
		k.decrypter[level] = s.framer.encrypter[level]
	}

	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	p := &s.packetCreator
	if p.packet.encryptionLevel != application || !s.sendControlFrame(quicFrame{typ: framePing}) || !f.conn.coalescedPacket.containsPacketOfEncryptionLevel(application) {
		t.Fatal("1-RTT packet did not enter the coalescer")
	}
	body := []byte("handshake")
	s.cryptoStream.substreams[handshakeData].sendBuffer.saveStreamData(body)
	s.cryptoStream.writeBufferedCryptoFrames()
	if s.hasPendingHandshake() {
		t.Fatal("a pending 1-RTT packet deferred Handshake CRYPTO")
	}

	m := &s.uberReceivedPacketManager.receivedPacketManagers[initialData]
	m.recordPacketReceived(&packetHeader{packetNumber: 23}, s.stats.start)
	m.ackTimeout = s.stats.start
	wire := f.flush()
	if s.err != nil || len(wire) != s.maxPacketLength() || !s.bufferedPackets.Empty() || !m.ackTimeout.IsZero() {
		t.Fatal("expected one padded datagram with the Initial ACK", len(wire), s.err)
	}
	for i, level := range []encryptionLevel{initial, handshake, application} {
		h, plain, tail := readPacket(t, k, wire)
		if h.getEncryptionLevel() != level || h.packetNumber != uint64(3-i) {
			t.Fatal("unexpected packet order", level, h.getEncryptionLevel(), h.packetNumber)
		}
		r := newReader(plain)
		var frames []quicFrame
		err := s.framer.collectIETFFrameData(&r, level, func(frame quicFrame) error {
			if frame.typ != framePadding {
				frames = append(frames, frame)
			}
			return nil
		})
		if err != nil || len(frames) != 1 || frames[0].typ != []quicFrameType{frameAck, frameCrypto, framePing}[i] {
			t.Fatal("unexpected coalesced frames", level, err, frames)
		}
		if level == initial && frames[0].ack.largestAcked != 23 || level == handshake && !bytes.Equal(frames[0].data, body) {
			t.Fatal("incorrect frame contents", level, frames)
		}
		wire = tail
	}
	if len(wire) != 0 {
		t.Fatal("unexpected trailing packet")
	}
}

// Retry can lose the first 0-RTT flight before the Client Finished is
// writable. The peer cannot acknowledge our 1-RTT retransmissions until
// it has processed that Finished.
func TestPTOWithBufferedFinishedAndLostEarlyData(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		t.Run(fmt.Sprintf("blocked=%v", blocked), func(t *testing.T) {
			testPTOWithBufferedFinishedAndLostEarlyData(t, blocked)
		})
	}
}

func testPTOWithBufferedFinishedAndLostEarlyData(t *testing.T, blocked bool) {
	s := activeTestSession(t)
	s.writer = &chromiumPacketWriter{pending: make(chan []byte, 1), forceWriteBlocked: blocked}
	defer s.writer.releaseBatch()
	s.cryptoStream.state = handshakeComplete
	s.framer.encrypter[handshake] = s.framer.encrypter[application]
	s.framer.decrypter[handshake] = s.framer.decrypter[application]
	m := s.sentPacketManager
	m.handshakeFinished = false
	m.sendAlgorithm.congestionWindow = minCongestionWindow
	st := s.createStream(0)
	const size = 1100
	st.sendBuffer.saveStreamData(make([]byte, 7*size))
	st.sendBuffer.onStreamDataConsumed(6 * size)
	st.finBuffered = true
	s.markConnectionLevelWriteBlocked(st.id)
	for i := 0; i < 6; i++ {
		pn := s.packetCreator.nextSendingPacketNumber()
		frame := quicFrame{typ: frameStream, id: st.id, offset: uint64(i * size), dataLength: size}
		m.sendTestPacket(pn, earlyData, s.stats.start, 1200, []quicFrame{frame}, false)
		s.packetCreator.packet.packetNumber = pn
		if i < 3 {
			m.unackedPackets.removeFromInFlight(m.unackedPackets.getTransmissionInfo(pn))
			m.markForRetransmission(pn, lossRetransmission, s.stats.start)
		}
	}
	b := &s.cryptoStream.substreams[handshakeData].sendBuffer
	b.saveStreamData([]byte("finished"))
	if s.canWrite(hasRetransmittableData, s.stats.start) || !st.hasPendingRetransmission() {
		t.Fatal("expected outstanding 0-RTT and a full congestion window")
	}
	peer := testPeerFramer(s.framer)
	now := s.stats.start
	// Lose the first Finished as well. Both an unsent Finished and an
	// outstanding one must take precedence over the 1-RTT retransmission.
	for i := 0; i < 2; i++ {
		now = now.Add(time.Second)
		s.onRetransmissionAlarm(now)
		if blocked {
			if len(s.writer.pending) != 0 {
				t.Fatal("probe bypassed a blocked writer")
			}
			// A late ACK may open the window before the socket unblocks.
			m.sendAlgorithm.congestionWindow = 12 * size
			s.writer.setForceWriteBlocked(false, now)
			s.onWriteUnblocked(now)
			m.sendAlgorithm.congestionWindow = minCongestionWindow
		}
		if s.writeBlockedStreams.numBlockedStreams() != 1 {
			t.Fatal("PTO dequeued the stream with new data still buffered")
		}
		if s.err != nil || len(s.writer.pending) != 1 || b.streamBytesWritten != b.streamOffset {
			t.Fatalf("PTO %d did not send Finished: %d/%d, %v", i, b.streamBytesWritten, b.streamOffset, s.err)
		}
		h, _, _ := readPacket(t, peer, <-s.writer.pending)
		if h.getEncryptionLevel() != handshake || !st.hasPendingRetransmission() {
			t.Fatalf("application retransmission consumed handshake probe %d", i)
		}
		if err := s.writer.onWriteComplete(datagramWrite{n: len(s.writer.packet)}); err != nil {
			t.Fatal(err)
		}
		s.writer.setForceWriteBlocked(blocked, now)
	}
	s.writer.setForceWriteBlocked(false, now)
	s.onHandshakeDoneReceived(now)
	m.sendAlgorithm.congestionWindow = 12 * size
	now = now.Add(time.Second)
	if s.sendAlarm().isSet() {
		s.alarms.fire(sendSlot, now)
	} else {
		s.onWriteUnblocked(now)
	}
	if s.err != nil || len(s.writer.pending) != 1 {
		t.Fatal("missing stream data after confirmation", s.err)
	}
	_, frames := readApplicationFrames(t, s, <-s.writer.pending)
	if len(frames) == 0 || frames[0].typ != frameStream || frames[0].offset != 0 || len(frames[0].data) < size {
		t.Fatal("early stream data missing from retransmission")
	}
}

func TestHandshakeRetransmissionBeforeHigherSpace(t *testing.T) {
	s := activeTestSession(t)
	s.sentPacketManager.handshakeFinished = false
	s.cryptoStream.state = handshakeComplete
	s.framer.encrypter[handshake] = s.framer.encrypter[application]
	s.framer.decrypter[handshake] = s.framer.decrypter[application]
	b := &s.cryptoStream.substreams[handshakeData].sendBuffer
	b.saveStreamData([]byte("one---two"))
	b.onStreamDataConsumed(9)
	b.onStreamDataLost(0, 3)
	b.onStreamDataLost(6, 3)
	st := s.createStream(0)
	payload := []byte("application")
	st.sendBuffer.saveStreamData(payload)
	st.sendBuffer.onStreamDataConsumed(uint64(len(payload)))
	s.sentPacketManager.sendTestPacket(s.packetCreator.nextSendingPacketNumber(), application, s.stats.start, 100, []quicFrame{{typ: frameStream, id: st.id, dataLength: uint16(len(payload)), data: payload}}, false)
	s.packetCreator.packet.packetNumber = s.packetCreator.nextSendingPacketNumber()
	k := testPeerFramer(s.framer)
	for i := 0; i < 2; i++ {
		wire := s.quicConnection.captureOnCanWrite(s.stats.start.Add(time.Millisecond))
		if s.err != nil || len(wire) == 0 {
			t.Fatal("missing datagram", i, s.err)
		}
		h, _, tail := readPacket(t, k, wire)
		if h.getEncryptionLevel() != handshake || (len(tail) != 0) != (i == 1) || s.hasPendingHandshake() != (i == 0) {
			t.Fatal("premature higher-space retransmission", i, h.getEncryptionLevel(), len(tail))
		}
		if i == 1 {
			app, _, rest := readPacket(t, k, tail)
			if app.getEncryptionLevel() != application || len(rest) != 0 {
				t.Fatal("expected one coalesced application packet")
			}
		}
	}
}

func TestControlFrameFlushes(t *testing.T) {
	for _, confirmed := range []bool{false, true} {
		testControlFrameFlushes(t, confirmed)
	}
}

func testControlFrameFlushes(t *testing.T, confirmed bool) {
	t.Helper()
	s := activeTestSession(t)
	s.sentPacketManager.handshakeFinished = confirmed
	if !confirmed {
		s.cryptoStream.state = handshakeComplete
	}
	st := s.createStream(0)
	st.WriteOrBufferData([]byte("later"), false)
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	// The second response cannot use the remaining eight bytes. AddFrame
	// must flush the first packet and retry before the later PING or STREAM.
	f := s.scopedPacketFlusher(make([]byte, s.maxPacketLength()), s.stats.start)
	s.packetCreator.packet.encryptionLevel = application
	s.packetCreator.setSoftMaxPacketLength(s.packetCreator.packetHeaderSize() + authTagSize + 9 + 8)
	if !s.sendPathResponse([]byte("12345678"), s.lastReceivedPacketInfo.reader, s.stats.start) || !s.sendPathResponse([]byte("ABCDEFGH"), s.lastReceivedPacketInfo.reader, s.stats.start) {
		t.Fatal("failed to retry the second response")
	}
	s.sendPingAtLevel(application, s.stats.start)
	if s.err != nil || s.stats.pingFramesSent != 1 {
		t.Fatal("PING did not flush the second packet", s.err)
	}
	wire := f.flush()
	if s.err != nil || len(wire) == 0 || s.bufferedPackets.Size() != 1 {
		t.Fatal("expected two datagrams", s.err, s.bufferedPackets.Size())
	}
	_, frames := readApplicationFrames(t, s, wire)
	if confirmed {
		// Only COALESCE clears needs_full_padding_. The direct packet fills
		// the remaining eight bytes before the saved PATH_RESPONSE.
		if len(frames) != 2 || frames[0].typ != framePadding || frames[0].value != 8 {
			t.Fatalf("direct PATH_RESPONSE padding: %+v", frames)
		}
		frames = frames[1:]
	}
	if len(frames) != 1 || frames[0].typ != framePathResponse || string(frames[0].data) != "12345678" {
		t.Fatalf("response retry order: %+v", frames)
	}
	_, frames = readApplicationFrames(t, s, s.popBufferedPacket())
	if confirmed {
		if len(frames) != 3 || frames[0].typ != framePadding {
			t.Fatalf("direct response was not padded: %+v", frames)
		}
		frames = frames[1:]
	}
	if len(frames) != 2 || frames[0].typ != framePathResponse || string(frames[0].data) != "ABCDEFGH" || frames[1].typ != framePing {
		t.Fatalf("PING flush order: %+v", frames)
	}
	frames = pendingApplicationFrames(t, s, s.maxPacketLength(), s.stats.start)
	if len(frames) != 1 || frames[0].typ != frameStream || string(frames[0].data) != "later" {
		t.Fatalf("missing stream: %+v", frames)
	}
}

func TestResetRemovesBlockedStream(t *testing.T) {
	s := activeTestSession(t)
	s.flowController.sendWindowOffset = 0
	first, middle, last := s.createStream(0), s.createStream(4), s.createStream(8)
	initializeTestStreams(s)
	streams := testStaticStreams(s)
	control, encoder := streams[0], streams[2]
	for _, st := range []*Stream{first, middle, last, control, encoder} {
		st.WriteOrBufferData([]byte("waiting"), false)
		if err := st.session.err; err != nil {
			t.Fatal(err)
		}
	}

	middle.ResetWithError(resetErrorFromIETF(0x10c))
	control.ResetWithError(resetErrorFromIETF(0x10c))
	if len(s.closedStreams) != 2 || s.streamMap[middle.id] != nil || s.streamMap[control.id] != nil ||
		!s.writeBlockedStreams.isStreamBlocked(middle.id) || !s.writeBlockedStreams.isStreamBlocked(control.id) {
		t.Fatal("reset unregistered the writer before closed stream cleanup")
	}
	s.cleanUpClosedStreams()
	if s.writeBlockedStreams.isStreamBlocked(middle.id) || s.writeBlockedStreams.isStreamBlocked(control.id) || s.writeBlockedStreams.priorityWriteScheduler.streamInfos[middle.id] != nil || s.writeBlockedStreams.numBlockedSpecialStreams() != 1 || s.writeBlockedStreams.numBlockedStreams() != 3 {
		t.Fatal("closed streams retained by blocked writer")
	}
	for _, st := range []*Stream{encoder, first, last} {
		if got := s.writeBlockedStreams.popFront(); got != st.id {
			t.Fatal("changed priority after unregistering", st.id)
		}
	}
	if s.writeBlockedStreams.numBlockedStreams() != 0 {
		t.Fatal("stale entry")
	}
}

// SendAllPendingAcks returns to the latched encryption level at the end
// of each packet number space. A non-default ACK is already serialized
// when the connection decides whether to request a retransmittable frame.
func TestAckRestoresDefaultEncryptionLevel(t *testing.T) {
	for _, tc := range []struct {
		name            string
		level           encryptionLevel
		count           int
		flushed, window bool
	}{
		{"handshake", application, 0, true, false},
		{"handshake_at_threshold", application, maxConsecutiveNonRetransmittablePackets - 1, true, true},
		{"default", handshake, 0, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := activeTestSession(t)
			s.sentPacketManager.handshakeFinished = false
			s.cryptoStream.state = handshakeComplete
			s.handshakePacketSent = true
			s.framer.encrypter[handshake] = s.framer.encrypter[application]
			s.framer.decrypter[handshake] = s.framer.decrypter[application]
			s.setDefaultEncryptionLevel(tc.level)
			s.consecutiveNonRetransmittable = tc.count
			m := &s.uberReceivedPacketManager.receivedPacketManagers[handshakeData]
			m.recordPacketReceived(&packetHeader{packetNumber: 23}, s.stats.start)
			m.ackTimeout = s.stats.start
			f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
			s.sendAllPendingAcks()
			if s.err != nil || s.encryptionLevel != tc.level || !m.ackTimeout.IsZero() {
				t.Fatal(s.err, s.encryptionLevel, m.ackTimeout)
			}
			if f.conn.coalescedPacket.containsPacketOfEncryptionLevel(handshake) != tc.flushed || f.conn.packetCreator.packet.hasAck == tc.flushed {
				t.Errorf("handshake serialized=%t, pending ACK=%t", f.conn.coalescedPacket.containsPacketOfEncryptionLevel(handshake), f.conn.packetCreator.packet.hasAck)
			}
			if tc.window {
				if s.consecutiveNonRetransmittable != 0 || f.conn.packetCreator.packet.encryptionLevel != application || !f.conn.packetCreator.hasPendingRetransmittableFrames() {
					t.Errorf("MAX_DATA at count %d: level=%v frames=%d", s.consecutiveNonRetransmittable, f.conn.packetCreator.packet.encryptionLevel, len(f.conn.packetCreator.queuedFrames))
				}
			} else if f.conn.packetCreator.hasPendingRetransmittableFrames() {
				t.Error("premature window update")
			}
			wire := f.flush()
			if s.err != nil || len(wire) == 0 {
				t.Fatal("missing datagram", s.err)
			}
			k := testPeerFramer(s.framer)
			h, plain, tail := readPacket(t, k, wire)
			if h.longPacketType != handshakePacket || (len(tail) > 0) != tc.window {
				t.Fatal("wrong coalesced packets", h, len(tail))
			}
			r := newReader(plain)
			var ack bool
			err := s.framer.collectIETFFrameData(&r, handshake, func(f quicFrame) error {
				ack = f.typ == frameAck && largestAcked(f.ack) == 23
				return nil
			})
			if err != nil || !ack {
				t.Fatal("missing Handshake ACK", err)
			}
			if tc.window {
				_, frames := readApplicationFrames(t, s, tail)
				if len(frames) != 1 || frames[0].typ != frameWindowUpdate || frames[0].id != invalidStreamID || frames[0].offset != s.flowController.receiveWindowOffset {
					t.Fatal("window update", frames)
				}
			}
		})
	}
}

func TestAckNeedsRetransmittableFrame(t *testing.T) {
	for _, count := range []int{maxConsecutiveNonRetransmittablePackets - 1, maxConsecutiveNonRetransmittablePackets} {
		s := activeTestSession(t)
		now := s.stats.start.Add(time.Millisecond)
		manager := &s.uberReceivedPacketManager.receivedPacketManagers[applicationData]
		manager.recordPacketReceived(&packetHeader{packetNumber: 8}, now)
		manager.ackTimeout = now
		s.consecutiveNonRetransmittable = count
		wire := s.quicConnection.captureOnCanWrite(now)
		if s.err != nil || len(wire) == 0 {
			t.Fatal("missing ACK", s.err)
		}
		_, frames := readApplicationFrames(t, s, wire)
		if len(frames) == 0 || frames[0].typ != frameAck || largestAcked(frames[0].ack) != 8 {
			t.Fatal("ACK", frames)
		}

		if count < maxConsecutiveNonRetransmittablePackets {
			if len(frames) != 1 || s.consecutiveNonRetransmittable != count+1 {
				t.Fatal("premature bundle", frames)
			}
		} else if len(frames) != 2 || frames[1].typ != frameWindowUpdate || frames[1].id != invalidStreamID || frames[1].offset != s.flowController.receiveWindowOffset || s.consecutiveNonRetransmittable != 0 {
			t.Fatal("expected connection window update", frames)
		}
	}
}

func (s *Session) hasStreamWrites() bool {
	return !s.flowController.isBlocked() && s.writeBlockedStreams.numBlockedStreams() != 0
}
