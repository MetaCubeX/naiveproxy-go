package core

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"
)

func TestHTTP3WriteOrBufferBody(t *testing.T) {
	t.Run("one packet at a time", func(t *testing.T) { testHTTP3WriteOrBufferBody(t, false) })
	t.Run("one ConsumeData call", func(t *testing.T) { testHTTP3WriteOrBufferBody(t, true) })
}

func testHTTP3WriteOrBufferBody(t *testing.T, batch bool) {
	s := activeTestSession(t)
	s.packetCreator.serverConnectionID = "abcdefgh"
	s.framer.encrypter[application] = creatorKeys(t)
	st := s.createStream(0)
	header := []byte{0, 1, 2, 3}
	body := make([]byte, 3455)
	for i := range body {
		body[i] = byte(len(header) + i)
	}

	outer := s.ScopedPacketFlusher()
	inner := s.ScopedPacketFlusher()
	if _, err := st.WriteOrBufferBody(header, body, true); err != nil {
		t.Fatal(err)
	}
	header[0]++
	body[0]++
	inner()
	buf := make([]byte, maxOutgoingPacketSize)
	now := time.Now()
	if wire, err := s.quicConnection.onCanWrite(buf, now); len(wire) != 0 || err != nil {
		t.Fatal("inner flush serialized packet", len(wire), err)
	}
	outer()
	var packets [][]byte
	if batch {
		// Retire the first two packets inside ConsumeData. The enclosing
		// flusher still owns the last packet, including its FIN.
		s.writer = &chromiumPacketWriter{}
		defer s.writer.releaseBatch()
		wire, err := s.quicConnection.onCanWrite(buf, now)
		if err != nil {
			t.Fatal(err)
		}
		b := s.writer.batch
		if b == nil || b.count != 2 || s.flusher.continuing {
			t.Fatal("ConsumeData did not fill the available writer in one call")
		}
		packets = [][]byte{b.packet(0), b.packet(1), wire}
	}
	// The same request was passed directly to the pinned packet creator:
	// G 0 1250 1 0 0 -1 2 0 0 4 0 16777216 0 4 3455 1 16777216
	for i, want := range []string{
		"1246.cc60b1f02240533281b33fdd35eb071990a6e38f84fbfb34717a926e9cd66994",
		"1250.33c0af033ce60230393e6e635def98b381e1330cb4fd30b4d3f4f326ce14ae4e",
		"1051.adaba9f281874dd1215050dca9a65fe072cf8a2217a14c0dc1040737db5b0c82",
	} {
		var wire []byte
		if batch {
			wire = packets[i]
		} else {
			var err error
			wire, err = s.quicConnection.onCanWrite(buf, now)
			if err != nil {
				t.Fatal(err)
			}
			if s.flusher.continuing != (i < 2) {
				t.Fatal("wrong ConsumeData continuation", i)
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
	s.writer = w
	defer w.releaseBatch()
	stream := s.createStream(0)
	body := bytes.Repeat([]byte("abc"), 1000)
	if err := stream.WriteOrBufferData(body, true); err != nil {
		t.Fatal(err)
	}
	now := s.stats.start
	receive := s.scopedPacketFlusher(nil, now)
	if err := s.maybeSendInResponseToPacket(now); err != nil {
		t.Fatal(err)
	}
	if w.isWriteBlocked() || len(w.pending) != 0 {
		t.Fatal("nested OnCanWrite submitted before ProcessUdpPacket finished")
	}
	if err := receive.finishReceive(nil); err != nil {
		t.Fatal(err)
	}
	if !w.isWriteBlocked() || len(w.pending) != 1 || w.batch == nil || w.batch.count != 3 {
		t.Fatal("the outer flusher must submit all three packets once")
	}
	var got []byte
	for i := 0; i < w.batch.count; i++ {
		header, frames := readApplicationFrames(t, s, w.batch.packet(i))
		if header.packetNumber != uint64(i+1) || len(frames) != 1 || frames[0].typ != fStream || frames[0].offset != uint64(len(got)) || frames[0].fin != (i == 2) {
			t.Fatal("stream batch order", i)
		}
		got = append(got, frames[0].data...)
	}
	if !bytes.Equal(got, body) {
		t.Fatal("stream batch payload changed")
	}
}

// The first packet is staged by ConsumeData. Pacing leaves no final
// datagram for the enclosing ProcessUdpPacket to submit alongside it.
func TestReceiveFlushOnPacingLimit(t *testing.T) {
	s := activeTestSession(t)
	w := &chromiumPacketWriter{pending: make(chan []byte, 2)}
	s.writer = w
	defer w.releaseBatch()
	m := s.sentPacketManager
	m.rttStats.smoothedRTT = 100 * time.Millisecond
	m.pacingSender.sender.window = minCongestionWindow
	m.pacingSender.setBurstTokens(0)
	stream := s.createStream(0)
	body := bytes.Repeat([]byte("abc"), 700)
	if err := stream.WriteOrBufferData(body, true); err != nil {
		t.Fatal(err)
	}
	now := s.stats.start
	outer := s.scopedPacketFlusher(nil, now)
	if err := s.maybeSendInResponseToPacket(now); err != nil {
		t.Fatal(err)
	}
	if !s.sendAlarm().isSet() || len(w.pending) != 0 || w.batch == nil || w.batch.count != 1 ||
		s.packetCreator.hasPendingFrames() || s.coalescedPacket.direct != nil {
		t.Fatal("expected one staged packet and no final packet while paced")
	}
	if err := outer.finishReceive(nil); err != nil || len(w.pending) != 1 {
		t.Fatal("lost staged packet at the pacing limit", err)
	}
	first := <-w.pending
	_, frames := readApplicationFrames(t, s, first)
	if len(frames) != 1 || frames[0].typ != fStream || frames[0].offset != 0 || frames[0].fin ||
		!bytes.HasPrefix(body, frames[0].data) {
		t.Fatal("incorrect first fragment")
	}
	n := len(frames[0].data)
	if err := w.onWriteComplete(datagramWrite{n: len(first)}); err != nil {
		t.Fatal(err)
	}
	now = s.sendAlarm().deadline()
	s.sendAlarm().cancel()
	if err := s.onSendAlarm(now); err != nil || len(w.pending) != 1 {
		t.Fatal("write did not resume", err)
	}
	_, frames = readApplicationFrames(t, s, <-w.pending)
	if len(frames) != 1 || frames[0].typ != fStream || frames[0].offset != uint64(n) ||
		!frames[0].fin || !bytes.Equal(body[n:], frames[0].data) || s.hasStreamWrites() {
		t.Fatal("incorrect final fragment")
	}
}

type bundleApplication struct {
	ClientApplication
	write func()
	reset func(*Stream)
}

func (a *bundleApplication) OnStreamReset(stream *Stream) {
	if a.reset != nil {
		a.reset(stream)
	}
}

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
	decoder.staticType = 3
	s.activateStream(decoder)
	st := s.createStream(0)
	s.application = &bundleApplication{write: func() {
		flush := decoder.ScopedPacketFlusher()
		defer flush()
		for _, fragment := range [][]byte{{3}, {0x80}} {
			if err := decoder.WriteOrBufferData(fragment, false); err != nil {
				t.Fatal(err)
			}
		}
	}}
	return s, decoder, st
}

func decoderPacket(t *testing.T, s *Session, alarm bool) []quicFrame {
	t.Helper()
	writer := s.writer
	var err error
	if alarm {
		err = s.onAckAlarm(s.stats.start)
	} else {
		err = s.writeIfNotBlocked(s.stats.start)
	}
	if err != nil || len(writer.pending) != 1 {
		t.Fatal("missing datagram", err)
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
	if err := st.WriteOrBufferData([]byte("outer"), false); err != nil {
		t.Fatal(err)
	}
	frames := decoderPacket(t, s, false)
	if len(frames) != 3 || frames[0].id != 6 || string(frames[0].data) != "\x03" ||
		frames[1].typ != fStreamDataBlocked || frames[1].offset != 1 || frames[1].id != 6 ||
		frames[2].id != st.id || string(frames[2].data) != "outer" || decoder.bufferedDataBytes() != 1 {
		t.Fatal("decoder flow control", frames)
	}
	if !decoder.flowController.updateSendWindowOffset(32) {
		t.Fatal("decoder window not blocked")
	}
	s.markConnectionLevelWriteBlocked(decoder.id)
	frames = decoderPacket(t, s, false)
	if len(frames) != 1 || frames[0].id != decoder.id || frames[0].offset != 1 || string(frames[0].data) != "\x80" ||
		decoder.bufferedDataBytes() != 0 || s.flowController.bytesSent != 7 {
		t.Fatal("decoder failed to resume", frames)
	}
}

func TestNestedControlFrameBundlesDecoderStream(t *testing.T) {
	s, decoder, _ := decoderWriteSession(t)
	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	defer f.clear()
	p := f.packetAtLevel(application)
	s.controlFrameManager.writeOrBufferWindowUpdate(4, 100)
	if p == nil || len(p.queuedFrames) != 2 || p.queuedFrames[0].typ != fStream || p.queuedFrames[0].id != decoder.id ||
		p.queuedFrames[1].typ != fMaxStreamData || p.queuedFrames[1].offset != 100 {
		t.Fatalf("expected decoder instructions before MAX_STREAM_DATA, got %+v", p.queuedFrames)
	}
}

func TestOpportunisticDecoderWrite(t *testing.T) {
	for _, trigger := range []string{"stream", "ack", "control", "stream-with-ack"} {
		t.Run(trigger, func(t *testing.T) {
			s, decoder, st := decoderWriteSession(t)
			if trigger == "stream" || trigger == "stream-with-ack" {
				if err := st.WriteOrBufferData([]byte("outer"), false); err != nil {
					t.Fatal(err)
				}
			}
			if trigger == "control" {
				s.controlFrameManager.writeOrBufferMaxStreams(42, false)
			}
			hasAck := trigger == "ack" || trigger == "stream-with-ack"
			if hasAck {
				m := &s.uberReceivedPacketManager.receivedPacketManagers[applicationData]
				m.recordPacketReceived(&packetHeader{packetNumber: 23}, s.stats.start)
				m.ackTimeout = s.stats.start
				if trigger == "stream-with-ack" {
					m.ackTimeout = s.stats.start.Add(time.Millisecond)
				}
			}
			frames := decoderPacket(t, s, trigger == "ack")
			if hasAck {
				if len(frames) == 0 || frames[0].typ != fAck || !s.uberReceivedPacketManager.getEarliestAckTimeout().IsZero() {
					t.Fatalf("ACK not bundled before decoder: %+v", frames)
				}
				frames = frames[1:]
			}
			if len(frames) == 0 || frames[0].typ != fStream || frames[0].id != decoder.id || string(frames[0].data) != "\x03\x80" {
				t.Fatalf("decoder not written in outer packet: %+v", frames)
			}
			switch trigger {
			case "ack":
				if len(frames) != 1 {
					t.Fatal("unexpected frames after decoder", frames)
				}
			case "control":
				if len(frames) != 2 || frames[1].typ != fMaxStreamsBidirectional {
					t.Fatal("control frame not bundled", frames)
				}
			default:
				if len(frames) != 2 || frames[1].id != st.id || string(frames[1].data) != "outer" {
					t.Fatal("outer data not bundled", frames)
				}
			}
			if s.hasStreamWrites() || decoder.HasBufferedData() || s.flusher.depth != 0 {
				t.Fatal("incomplete nested write")
			}
		})
	}
}

func TestPacketFlushScopeAndPriority(t *testing.T) {
	s := activeTestSession(t)
	one, two := s.createStream(0), s.createStream(4)
	send := func(st *Stream, n int) {
		t.Helper()
		if err := st.WriteOrBufferData(make([]byte, n), false); err != nil {
			t.Fatal(err)
		}
	}
	now := s.stats.start
	makePacket := func() []quicFrame {
		t.Helper()
		f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), now)
		f.coalesced.limit = 1250
		s.onCanWrite(&f)
		wire, err := f.flush()
		if err != nil {
			t.Fatal(err)
		}
		if len(wire) == 0 {
			return nil
		}
		header, packet := readApplicationFrames(t, s, wire)
		// Keep the congestion window open while testing stream priority.
		pn := header.packetNumber
		now = now.Add(time.Millisecond)
		if err := s.onAckFrame(application, pn, &ackFrame{largestAcked: pn, packets: packetNumberQueue{{pn, pn + 1}}}, now, now); err != nil {
			t.Fatal(err)
		}
		var frames []quicFrame
		for _, frame := range packet {
			if frame.typ == fStream {
				frames = append(frames, frame)
			}
		}
		return frames
	}
	// Distinct synchronous writes flush separately.
	send(one, 10)
	send(two, 20)
	for _, st := range []*Stream{one, two} {
		if frames := makePacket(); len(frames) != 1 || frames[0].id != st.id {
			t.Fatalf("independent writes: %+v", frames)
		}
	}
	done := s.ScopedPacketFlusher()
	send(two, 6)
	send(one, 9)
	done()
	if frames := makePacket(); len(frames) != 2 || frames[0].id != two.id || frames[1].id != one.id {
		t.Fatalf("one scope: %+v", frames)
	}

	// The 16000-byte priority batch matters only when a write is blocked
	// and requeued. A single active ConsumeData can exceed that threshold.
	send(one, 36000)
	send(two, 7)
	s.pauseStreamWrites()
	for i := 0; i < 15; i++ {
		if frames := makePacket(); len(frames) != 1 || frames[0].id != one.id {
			t.Fatalf("interleaved active write at %d", i)
		}
	}
	if s.flusher.active.stream != one || s.writeBlockedStreams.bytesLeftForBatchWrite[one.priority.Urgency] != 0 {
		t.Fatal("priority accounting")
	}
	s.pauseStreamWrites()
	if frames := makePacket(); len(frames) != 2 || frames[0].id != two.id || frames[1].id != one.id {
		t.Fatal("did not yield after pacing block")
	}
	one.Reset(0x10c)
	if frames := makePacket(); len(frames) != 0 || s.hasStreamWrites() {
		t.Fatal("reset resumed a partial write")
	}
}

func writtenStreamData(t *testing.T, s *Session, f quicFrame) string {
	t.Helper()
	if f.typ != fStream || f.data != nil {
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
		st := s.createStream(0)
		window := &st.flowController
		if sessionBlocked {
			window = &s.flowController
		}
		window.sendWindowOffset = 2
		if _, err := st.WriteOrBufferBody([]byte("HEAD"), []byte("body"), true); err != nil {
			t.Fatal(err)
		}
		frames := pendingApplicationFrames(t, s, 1250, s.stats.start)
		blocked := fStreamDataBlocked
		if sessionBlocked {
			blocked = fDataBlocked
		}
		// With an active outer flusher, MaybeSendBlocked goes through
		// WriteBufferedFrames while the STREAM is still in this packet.
		if len(frames) != 2 || string(frames[0].data) != "HE" || frames[0].fin || st.finSent || s.hasStreamWrites() ||
			frames[1].typ != blocked || frames[1].offset != 2 || s.stats.blockedFramesSent != 1 {
			t.Fatalf("partial admission or premature FIN (%v): %+v", sessionBlocked, frames)
		}
		if !window.updateSendWindowOffset(12) {
			t.Fatal("window not blocked")
		}
		if !sessionBlocked {
			s.markConnectionLevelWriteBlocked(st.id)
		}
		frames = pendingApplicationFrames(t, s, 1250, s.stats.start)
		if len(frames) != 1 || string(frames[0].data) != "ADbody" || frames[0].offset != 2 || !frames[0].fin || !st.finSent || s.stats.blockedFramesSent != 1 {
			t.Fatal("pending write did not resume", sessionBlocked)
		}
		if st.sendBuffer.streamBytesWritten != 8 || s.flowController.bytesSent != 8 || st.flowController.bytesSent != 8 {
			t.Fatal("flow delta")
		}
	}
}

// Exercise one connection flush with an optional coalescing limit. Inspect
// the plaintext at the receiving end, after packet protection and padding.
func pendingApplicationFrames(t *testing.T, s *Session, limit int, now time.Time) []quicFrame {
	t.Helper()
	f := s.scopedPacketFlusher(make([]byte, s.maxPacketLength()), now)
	f.coalesced.limit = uint16(limit)
	s.onCanWrite(&f)
	wire, err := f.flush()
	if err != nil || len(wire) == 0 {
		t.Fatal("missing datagram", err)
	}
	if f.coalesced.buffer != nil || f.current.queuedFrames != nil {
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
	frames := []frameRecord{
		{typ: fStream, id: 8, length: 1},
		{typ: fStream, id: 0, length: 1},
		{typ: fStream, id: 4, length: 1},
	}
	for _, f := range frames {
		st := s.createStream(f.id)
		st.sendBuffer.saveStreamData([]byte{byte(f.id)})
		st.sendBuffer.onStreamDataConsumed(1)
		s.onFrameLost(application, f)
	}
	s.onFrameLost(application, frames[0])
	s.flusher.lossFast = true
	lost := &s.streamsWithPendingRetransmission
	if lost.size() != 3 || lost.begin().key != 8 {
		t.Fatal("repeat loss changed queue")
	}
	if !s.onFrameAcked(application, frames[1], 0, s.stats.start, false) ||
		lost.size() != 2 || lost.begin().next.key != 4 || !s.flusher.lossFast {
		t.Fatal("ack of middle entry disturbed queued retransmission")
	}
	if !s.onFrameAcked(application, frames[0], 0, s.stats.start, false) ||
		lost.size() != 1 || lost.begin().key != 4 || s.flusher.lossFast {
		t.Fatal("ack of first entry left a suspended write")
	}
	packet := pendingApplicationFrames(t, s, 1250, s.stats.start)
	if len(packet) != 1 || packet[0].id != 4 || !lost.empty() {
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
	s.onFrameLost(application, frameRecord{typ: fStream, id: 0, length: uint64(len(data)), fin: true})
	if err := next.WriteOrBufferData([]byte("after"), false); err != nil {
		t.Fatal(err)
	}
	var recovered []byte
	for i := 0; i < 3; i++ {
		frames := pendingApplicationFrames(t, s, 1250, time.Now())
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
	if !bytes.Equal(recovered, data) || first.hasPendingRetransmission() || s.flusher.lossFast {
		t.Fatal("bad retransmission")
	}
}

func TestResetWithError(t *testing.T) {
	for _, acknowledged := range []bool{false, true} {
		s := activeTestSession(t)
		st := s.createStream(0)
		if err := st.onStreamFrame(quicFrame{typ: fStream, fin: true, dataLength: 6, data: []byte("unread")}); err != nil {
			t.Fatal(err)
		}
		if err := st.WriteOrBufferData([]byte("sent"), true); err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		if _, err := s.quicConnection.onCanWrite(make([]byte, maxOutgoingPacketSize), now); err != nil {
			t.Fatal(err)
		}
		if acknowledged {
			if err := s.onAckFrame(application, 1, &ackFrame{largestAcked: 1, packets: packetNumberQueue{{1, 2}}}, now.Add(time.Millisecond), now.Add(time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			if err := s.processFrame(application, quicFrame{typ: fStopSending, id: 0, value: 0x102}, now); err != nil || st.rstSent {
				t.Fatal("peer STOP_SENDING reset acknowledged bytes", err)
			}
		}
		st.Reset(0x10c)
		st.Reset(0x10d)
		frames := s.controlFrameManager.testFrames()
		if len(frames) != 2 || frames[0].typ != fStopSending || frames[1].typ != fRSTStream || frames[1].offset != 4 || frames[0].value != 0x10c || frames[1].value != 0x10c {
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
	st := s.createStream(0)
	now := s.stats.start.Add(time.Millisecond)
	peer := peerPacket(t, s, 1, quicFrame{typ: fRSTStream, id: st.id, offset: 31, value: 0x10c})
	if err := s.processUDPPacket(peer, now, now); err != nil {
		t.Fatal(err)
	}
	if !st.readSideClosed || st.writeSideClosed || !st.rstReceived || st.stopSendingSent || st.rstSent || s.controlFrameManager.willingToWrite() {
		t.Fatal("peer reset triggered a local reset")
	}
	if err := st.WriteOrBufferData([]byte("still writable"), false); err != nil {
		t.Fatal(err)
	}
	st.Reset(0x10d)
	st.Reset(0x102)
	st.CancelRead(0x102)
	st.CancelWrite(0x102)
	buf := make([]byte, maxOutgoingPacketSize)
	wire, err := s.quicConnection.onCanWrite(buf, now)
	if err != nil || len(wire) == 0 {
		t.Fatal("missing reset pair", err)
	}
	k := testPeerFramer(s.framer)
	_, plain, tail := readPacket(t, k, wire)
	var control []quicFrame
	r := newReader(plain)
	err = s.framer.collectIETFFrameData(&r, application, func(f quicFrame) error {
		if f.typ != fAck {
			control = append(control, f)
		}
		return nil
	})
	if err != nil || len(tail) != 0 || len(control) != 2 || control[0].typ != fStopSending || control[1].typ != fRSTStream || control[1].offset != 0 {
		t.Fatalf("wire reset pair: %+v, %v", control, err)
	}
	for _, f := range control {
		if f.value != 0x10d || f.id != st.id {
			t.Fatalf("wrong code or stream: %+v", f)
		}
	}
	if extra, err := s.quicConnection.onCanWrite(buf, now); err != nil || len(extra) != 0 || s.flowController.bytesConsumed != 31 || len(s.streamMap) != 0 {
		t.Fatalf("duplicate reset or retained flow credit: %d %d %v", len(extra), s.flowController.bytesConsumed, err)
	}
}

// WritePendingCryptoRetransmission processes each gap in the same
// ScopedPacketFlusher. Only the last packet at that level may trigger
// MaybeCoalescePacketOfHigherSpace when the scope is released.
func TestNoApplicationKeysNeededForSkippedRetransmissions(t *testing.T) {
	s := initialTestHandshaker(t).session
	writer := &chromiumPacketWriter{pending: make(chan []byte, 1)}
	s.writer = writer
	frames := []frameRecord{{typ: fPing}, {typ: fStream, id: 4, length: 8}}
	if !s.retransmitFrames(initial, frames, ptoRetransmission, s.stats.start) || len(writer.pending) != 0 || s.err != nil {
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
	s.sentPacketManager.sendTestPacket(1, handshake, s.stats.start, 120, []quicFrame{{typ: fCrypto, data: data, dataLength: uint16(len(data))}}, false)
	st := s.createStream(0)
	payload := []byte("stream")
	st.sendBuffer.saveStreamData(payload)
	st.sendBuffer.onStreamDataConsumed(uint64(len(payload)))
	s.sentPacketManager.sendTestPacket(2, application, s.stats.start, 120, []quicFrame{{typ: fStream, id: st.id, data: payload, dataLength: uint16(len(payload))}}, false)
	s.packetCreator.packetNumber = 2
	for _, space := range []packetNumberSpace{handshakeData, applicationData} {
		m := &s.uberReceivedPacketManager.receivedPacketManagers[space]
		m.recordPacketReceived(&packetHeader{packetNumber: uint64(space) + 23}, s.stats.start)
		m.ackTimeout = s.stats.start
	}
	f := s.scopedPacketFlusher(s.writer.buffer[:], s.stats.start)
	s.sendAllPendingAcks(&f)
	if f.err != nil || len(s.writer.pending) != 0 || !f.coalesced.containsPacketOfEncryptionLevel(handshake) || f.current.encryptionLevel != application || !f.current.hasAck {
		t.Fatal("nested handshake retransmission should leave the application ACK open", f.err, len(s.writer.pending), f.current)
	}
	if err := f.submit(); err != nil || len(s.writer.pending) != 1 {
		t.Fatal("expected one datagram", err, len(s.writer.pending))
	}
	k := testPeerFramer(s.framer)
	wire := <-s.writer.pending
	for _, level := range []encryptionLevel{handshake, application} {
		h, plain, tail := readPacket(t, k, wire)
		wire = tail
		r := newReader(plain)
		var frames []quicFrame
		err := s.framer.collectIETFFrameData(&r, level, func(frame quicFrame) error {
			if frame.typ != fPadding {
				frames = append(frames, frame)
			}
			return nil
		})
		typ, want := uint64(fCrypto), data
		if level == application {
			typ, want = fStream, payload
		}
		if err != nil || h.getEncryptionLevel() != level || len(frames) != 2 || frames[0].typ != fAck || frames[1].typ != typ || string(frames[1].data) != string(want) {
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
	p := f.packetAtLevel(application)
	if p == nil || !s.sendControlFrame(quicFrame{typ: fPing}) || !f.coalesced.containsPacketOfEncryptionLevel(application) {
		t.Fatal("1-RTT packet did not enter the coalescer")
	}
	body := []byte("handshake")
	s.cryptoStream.substreams[handshakeData].sendBuffer.saveStreamData(body)
	s.cryptoStream.writeBufferedCryptoFrames(&f)
	if s.cryptoStream.hasBufferedCryptoFrames() || s.flusher.continuing {
		t.Fatal("a pending 1-RTT packet deferred Handshake CRYPTO")
	}

	m := &s.uberReceivedPacketManager.receivedPacketManagers[initialData]
	m.recordPacketReceived(&packetHeader{packetNumber: 23}, s.stats.start)
	m.ackTimeout = s.stats.start
	wire, err := f.flush()
	if err != nil || len(wire) != s.maxPacketLength() || !s.bufferedPackets.Empty() || !m.ackTimeout.IsZero() {
		t.Fatal("expected one padded datagram with the Initial ACK", len(wire), err)
	}
	for i, level := range []encryptionLevel{initial, handshake, application} {
		h, plain, tail := readPacket(t, k, wire)
		if h.getEncryptionLevel() != level || h.packetNumber != uint64(3-i) {
			t.Fatal("unexpected packet order", level, h.getEncryptionLevel(), h.packetNumber)
		}
		r := newReader(plain)
		var frames []quicFrame
		err := s.framer.collectIETFFrameData(&r, level, func(frame quicFrame) error {
			if frame.typ != fPadding {
				frames = append(frames, frame)
			}
			return nil
		})
		if err != nil || len(frames) != 1 || frames[0].typ != []uint64{fAck, fCrypto, fPing}[i] {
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
	s.sentPacketManager.sendTestPacket(s.packetCreator.nextSendingPacketNumber(), application, s.stats.start, 100, []quicFrame{{typ: fStream, id: st.id, dataLength: uint16(len(payload)), data: payload}}, false)
	s.packetCreator.packetNumber = s.packetCreator.nextSendingPacketNumber()
	k := testPeerFramer(s.framer)
	for i := 0; i < 2; i++ {
		wire, err := s.quicConnection.onCanWrite(make([]byte, maxOutgoingPacketSize), s.stats.start.Add(time.Millisecond))
		if err != nil || len(wire) == 0 {
			t.Fatal("missing datagram", i, err)
		}
		h, _, tail := readPacket(t, k, wire)
		if h.getEncryptionLevel() != handshake || (len(tail) != 0) != (i == 1) || s.flusher.continuing != (i == 0) {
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
	if err := st.WriteOrBufferData([]byte("later"), false); err != nil {
		t.Fatal(err)
	}
	// The second response cannot use the remaining eight bytes. AddFrame
	// must flush the first packet and retry before the later PING or STREAM.
	f := s.scopedPacketFlusher(make([]byte, s.maxPacketLength()), s.stats.start)
	base := s.packetCreator.startPacket(application, 1, s.maxPacketLength())
	f.coalesced.limit = uint16(base.packetSize() + authTagSize + 9 + 8)
	if !s.sendPathResponse([]byte("12345678")) || !s.sendPathResponse([]byte("ABCDEFGH")) {
		t.Fatal("failed to retry the second response")
	}
	if err := s.sendPingAtLevel(application, s.stats.start); err != nil || s.stats.pingFramesSent != 1 {
		t.Fatal("PING did not flush the second packet", err)
	}
	wire, err := f.flush()
	if err != nil || len(wire) == 0 || s.bufferedPackets.Size() != 1 {
		t.Fatal("expected two datagrams", err, s.bufferedPackets.Size())
	}
	_, frames := readApplicationFrames(t, s, wire)
	if confirmed {
		// Only COALESCE clears needs_full_padding_. The direct packet fills
		// the remaining eight bytes before the saved PATH_RESPONSE.
		if len(frames) != 2 || frames[0].typ != fPadding || frames[0].value != 8 {
			t.Fatalf("direct PATH_RESPONSE padding: %+v", frames)
		}
		frames = frames[1:]
	}
	if len(frames) != 1 || frames[0].typ != fPathResponse || string(frames[0].data) != "12345678" {
		t.Fatalf("response retry order: %+v", frames)
	}
	_, frames = readApplicationFrames(t, s, s.writeQueuedPackets())
	if confirmed {
		if len(frames) != 3 || frames[0].typ != fPadding {
			t.Fatalf("direct response was not padded: %+v", frames)
		}
		frames = frames[1:]
	}
	if len(frames) != 2 || frames[0].typ != fPathResponse || string(frames[0].data) != "ABCDEFGH" || frames[1].typ != fPing {
		t.Fatalf("PING flush order: %+v", frames)
	}
	frames = pendingApplicationFrames(t, s, s.maxPacketLength(), s.stats.start)
	if len(frames) != 1 || frames[0].typ != fStream || string(frames[0].data) != "later" {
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
		if err := st.WriteOrBufferData([]byte("waiting"), false); err != nil {
			t.Fatal(err)
		}
	}
	s.pauseStreamWrites()
	middle.Reset(0x10c)
	control.Reset(0x10c)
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
			s.sendAllPendingAcks(&f)
			if f.err != nil || s.err != nil || s.encryptionLevel != tc.level || !m.ackTimeout.IsZero() {
				t.Fatal(f.err, s.err, s.encryptionLevel, m.ackTimeout)
			}
			if f.coalesced.containsPacketOfEncryptionLevel(handshake) != tc.flushed || f.current.hasAck == tc.flushed {
				t.Errorf("handshake serialized=%t, pending ACK=%t", f.coalesced.containsPacketOfEncryptionLevel(handshake), f.current.hasAck)
			}
			if tc.window {
				if s.consecutiveNonRetransmittable != 0 || f.current.encryptionLevel != application || !f.current.hasPendingRetransmittableFrames() {
					t.Errorf("MAX_DATA at count %d: level=%v frames=%d", s.consecutiveNonRetransmittable, f.current.encryptionLevel, len(f.current.queuedFrames))
				}
			} else if f.current.hasPendingRetransmittableFrames() {
				t.Error("premature window update")
			}
			wire, err := f.flush()
			if err != nil || len(wire) == 0 {
				t.Fatal("missing datagram", err)
			}
			k := testPeerFramer(s.framer)
			h, plain, tail := readPacket(t, k, wire)
			if h.longPacketType != handshakePacket || (len(tail) > 0) != tc.window {
				t.Fatal("wrong coalesced packets", h, len(tail))
			}
			r := newReader(plain)
			var ack bool
			err = s.framer.collectIETFFrameData(&r, handshake, func(f quicFrame) error {
				ack = f.typ == fAck && largestAcked(f.ack) == 23
				return nil
			})
			if err != nil || !ack {
				t.Fatal("missing Handshake ACK", err)
			}
			if tc.window {
				_, frames := readApplicationFrames(t, s, tail)
				if len(frames) != 1 || frames[0].typ != fMaxData || frames[0].offset != s.flowController.receiveWindowOffset {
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
		wire, err := s.quicConnection.onCanWrite(make([]byte, maxOutgoingPacketSize), now)
		if err != nil || len(wire) == 0 {
			t.Fatal("missing ACK", err)
		}
		_, frames := readApplicationFrames(t, s, wire)
		if len(frames) == 0 || frames[0].typ != fAck || largestAcked(frames[0].ack) != 8 {
			t.Fatal("ACK", frames)
		}

		if count < maxConsecutiveNonRetransmittablePackets {
			if len(frames) != 1 || s.consecutiveNonRetransmittable != count+1 {
				t.Fatal("premature bundle", frames)
			}
		} else if len(frames) != 2 || frames[1].typ != fMaxData || frames[1].offset != s.flowController.receiveWindowOffset || s.consecutiveNonRetransmittable != 0 {
			t.Fatal("expected connection window update", frames)
		}
	}
}
