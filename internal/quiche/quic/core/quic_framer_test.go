package core

import (
	"bytes"
	"fmt"
	"math/rand"
	"strings"
	"testing"
	"time"
)

func sampleFrames() []quicFrame {
	return []quicFrame{
		paddingFrame{numPaddingBytes: 4}.quicFrame(),
		pingFrame{}.quicFrame(),
		(&ackFrame{largestAcked: 1 << 31, packets: packetNumberQueue{{1, 2}, {3, 15}, {25, 123}, {1 << 31, 1<<31 + 1}}, ackDelayTime: 256 * time.Microsecond}).quicFrame(),
		(&ackFrame{largestAcked: 99998, packets: packetNumberQueue{{62, 99999}}, ackDelayTime: 8 * time.Microsecond, ecnCounters: &ecnCounts{0, 1, 31}}).quicFrame(),
		rstStreamFrame{streamID: 12, byteOffset: 1 << 33, ietfErrorCode: 0x10c}.quicFrame(),
		stopSendingFrame{streamID: 13, ietfErrorCode: 0x10a}.quicFrame(),
		cryptoFrame{offset: 30, dataLength: 5, dataBuffer: []byte("hello")}.quicFrame(),
		newTokenFrame{token: []byte{0, 1, 2, 3}}.quicFrame(),
		streamFrame{streamID: 4}.quicFrame(),
		streamFrame{streamID: 0, offset: 33, dataLength: 3, dataBuffer: []byte("xyz"), fin: true}.quicFrame(),
		streamFrame{streamID: 1 << 31, offset: 1<<32 + 34, dataLength: 65, dataBuffer: bytes.Repeat([]byte{1}, 65)}.quicFrame(),
		windowUpdateFrame{streamID: getInvalidStreamID(), maxData: 1 << 35}.quicFrame(),
		windowUpdateFrame{streamID: 24, maxData: 1 << 26}.quicFrame(),
		maxStreamsFrame{streamCount: 123}.quicFrame(),
		maxStreamsFrame{unidirectional: true, streamCount: 15}.quicFrame(),
		blockedFrame{streamID: getInvalidStreamID(), offset: 65536}.quicFrame(),
		blockedFrame{streamID: 8, offset: 2}.quicFrame(),
		streamsBlockedFrame{streamCount: 4095}.quicFrame(),
		streamsBlockedFrame{unidirectional: true, streamCount: 1 << 30}.quicFrame(),
		newConnectionIDFrame{sequenceNumber: 4, retirePriorTo: 3, connectionID: "abcdefgh"}.quicFrame(),
		retireConnectionIDFrame{sequenceNumber: 9}.quicFrame(),
		pathChallengeFrame{dataBuffer: pathFrameBuffer([]byte("12345678"))}.quicFrame(),
		pathResponseFrame{dataBuffer: pathFrameBuffer([]byte("87654321"))}.quicFrame(),
		newConnectionCloseFrame(qProtocolViolation, 0, "message", fStream).quicFrame(),
		(&ConnectionError{Code: 0x100, Application: true, Reason: "closed", internal: qIETFGQUICErrorMissing}).quicFrame(),
		handshakeDoneFrame{}.quicFrame(),
		immediateAckFrame{}.quicFrame(),
		datagramFrame{data: []byte("abc"), datagramLength: uint16(len([]byte("abc")))}.quicFrame(),
		ackFrequencyFrame{sequenceNumber: 5, ackElicitingThreshold: 2, reorderingThreshold: 3, requestedMaxAckDelay: 25 * time.Millisecond}.quicFrame(),
	}
}

func encodeTestFrame(t *testing.T, q *quicFramer, frame quicFrame, last bool) []byte {
	t.Helper()
	length := q.getSerializedFrameLength(&frame, maxOutgoingPacketSize, true, last)
	frames := []quicFrame{frame}
	capacity := length
	if !last {
		frames = append(frames, pingFrame{}.quicFrame())
		capacity++
	}
	w := newWriter(make([]byte, capacity))
	if length == 0 || q.appendIETFFrames(frames, &w) != capacity {
		t.Fatalf("encoding %#v length %d vs %d", frame, capacity, w.Length())
	}
	return w.Data()[:length]
}

func TestFramerRoundTrip(t *testing.T) {
	q := newQuicFramer()
	frames := sampleFrames()
	for _, f := range frames {
		for _, last := range []bool{false, true} {
			data := encodeTestFrame(t, q, f, last)
			r := newReader(data)

			count := 0
			err := q.collectIETFFrameData(&r, application, func(back quicFrame) error {
				count++
				if back.typ != f.typ || f.typ == frameMaxStreams && back.maxStreamsFrame.unidirectional != f.maxStreamsFrame.unidirectional ||
					f.typ == frameStreamsBlocked && back.streamsBlockedFrame.unidirectional != f.streamsBlockedFrame.unidirectional {
					t.Fatalf("frame tag or direction changed for %x", data)
				}
				encoded := encodeTestFrame(t, q, back, last)
				if !bytes.Equal(data, encoded) {
					t.Fatalf("roundtrip %#v %x vs %x", f, data, encoded)
				}

				return nil
			})
			if err != nil || count != 1 {
				t.Fatalf("parse %x returned %v count %d", data, err, count)
			}
		}
	}
	w := newWriter(make([]byte, 2048))
	if q.appendIETFFrames(frames, &w) == 0 {
		t.Fatal("all frames")
	}
	r := newReader(w.Data())
	count := 0
	err := q.collectIETFFrameData(&r, application, func(quicFrame) error { count++; return nil })
	if err != nil || count != len(frames) {
		t.Fatalf("all frames %v count %d", err, count)
	}
}

func (f *quicFrame) testPayload() []byte {
	switch f.typ {
	case frameStream:
		return f.streamFrame.dataBuffer
	case frameCrypto:
		return f.cryptoFrame.dataBuffer
	case frameNewToken:
		return f.newTokenFrame.token
	case frameDatagram:
		return f.datagramFrame.data
	case framePathChallenge:
		return f.pathChallengeFrame.dataBuffer[:]
	case framePathResponse:
		return f.pathResponseFrame.dataBuffer[:]
	default:
		return nil
	}
}

func TestReceivedFramePayloadStorage(t *testing.T) {
	q := newQuicFramer()
	for _, f := range sampleFrames() {
		if len(f.testPayload()) == 0 {
			continue
		}
		for _, last := range []bool{true, false} {
			data := encodeTestFrame(t, q, f, last)
			r := newReader(data)
			var parsed quicFrame
			err := q.collectIETFFrameData(&r, application, func(frame quicFrame) error {
				parsed = frame
				return nil
			})
			if err != nil || !bytes.Equal(parsed.testPayload(), f.testPayload()) {
				t.Fatalf("frame %#x data %x, error %v", f.typ, parsed.testPayload(), err)
			}
			for i := range data {
				data[i] ^= 0xa5
			}
			want := bytes.Clone(f.testPayload())
			switch f.typ {
			case frameStream, frameCrypto, frameDatagram:
				for i := range want {
					want[i] ^= 0xa5
				}
			}
			if !bytes.Equal(parsed.testPayload(), want) {
				t.Fatalf("frame %#x after packet reuse got %x, want %x", parsed.typ, parsed.testPayload(), want)
			}
		}
	}
}

func TestDatagramFramePacketLength(t *testing.T) {
	// An oversized reader exercises the QuicPacketLength conversion even
	// though a UDP packet cannot reach this size.
	q := newQuicFramer()
	for _, noLength := range []bool{false, true} {
		for _, n := range []int{0, 65535, 65536, 65538} {
			w := newWriter(make([]byte, n+8))
			if !noLength && !w.WriteVarInt62(uint64(n)) {
				t.Fatal("length")
			}
			if !w.WriteBytes(make([]byte, n)) {
				t.Fatal("data")
			}
			var f datagramFrame
			r := newReader(w.Data())
			if !q.processDatagramFrame(&r, noLength, &f) || !r.IsDoneReading() ||
				f.datagramLength != uint16(n) || len(f.data) != int(uint16(n)) {
				t.Fatalf("length %d, no length %t, data %d, remaining %d", n, noLength, len(f.data), r.BytesRemaining())
			}
		}
	}
}

func TestProcessIETFFrameData(t *testing.T) {
	var cases referenceCases
	q := newQuicFramer()
	add := func(data []byte, level encryptionLevel) {
		r := newReader(data)
		count := 0
		err := q.collectIETFFrameData(&r, level, func(quicFrame) error { count++; return nil })
		code := qNoError
		reason := ""
		if err != nil {
			ce := err.(*ConnectionError)
			code, reason = ce.internal, ce.Reason
		}
		cases.check(fmt.Sprintf("F %d %s", level, hexStr(data)), bit(err == nil), uint32(code), r.BytesRemaining(), count, reason)
	}
	rng := rand.New(rand.NewSource(1143))
	for _, f := range sampleFrames() {
		b := encodeTestFrame(t, q, f, false)

		for i := 0; i <= len(b); i++ {
			for level := initial; level < levelCount; level++ {
				add(b[:i], level)
			}
		}
		for i := range b {
			for bit := 0; bit < 8; bit++ {
				sample := bytes.Clone(b)
				sample[i] ^= 1 << bit
				add(sample, application)
			}
		}
	}
	for typ := 0; typ < 256; typ++ {
		for j := 0; j < 12; j++ {
			b := make([]byte, rng.Intn(55))
			rng.Read(b)
			add(append(WriteVarInt(nil, uint64(typ)), b...), encryptionLevel(j%4))
		}
	}
	for _, v := range []uint64{1 << 16, 1<<30 + 1, 1 << 32, maxVarInt} {
		for _, typ := range []byte{4, 5, 6, 7, 10, 11, 0x11, 0x12, 0x13, 0x16, 0x17} {
			add(WriteVarInt([]byte{typ}, v), application)
			add(WriteVarInt([]byte{typ, 0}, v), application)
		}
	}
	for _, b := range []string{
		"0201", "0200000000", "0201000002", "02020101000000", "02040001000304",
		"4000", "400100", "1c000000", "1d40000130", "0301000000000000", "18010000",
		"c000000000000000", "2e", "24", "83178307", "83178308", "40af010280ffffff00",
	} {
		for l := initial; l < levelCount; l++ {
			add(unhex(t, b), l)
		}
	}
	cases.run(t, "3e66b8cdd9dacb71188f92bf8112aba6745d33a973de3a0520145261062bdf3a")
}

func TestConnectionErrorDetails(t *testing.T) {
	for _, code := range []QuicErrorCode{qNoError, qInternalError, qProtocolViolation, qTLSBadCertificate, qHTTPFrameError} {
		e := newConnectionCloseFrame(code, 0, "peer: detail", 1)
		e.Reason = generateErrorString(e.Reason, e.internal)
		e.internal = 0
		maybeExtractQuicErrorCode(e)
		if e.internal != code || e.Reason != "peer: detail" {
			t.Fatalf("mismatch %#v", e)
		}
	}
	e := newConnectionCloseFrame(qIETFGQUICErrorMissing, 0, strings.Repeat("x", 1000), 0)
	if phrase := generateErrorString(e.Reason, e.internal); len(phrase) != 1000 || len(truncateErrorString(phrase)) != 256 || truncatedErrorStringSize(phrase) != 256 {
		t.Fatal("truncate")
	}
	e.Code = 1
	e.Reason = "4294967295:peer:detail:"
	maybeExtractQuicErrorCode(e)
	if e.internal != 0xffffffff || e.Reason != "peer:detail:" {
		t.Fatalf("max uint32 %#v", e)
	}
	wire := generateErrorString(strings.Repeat("x", maxErrorStringLength-1), e.internal)
	if truncatedErrorStringSize(wire) != maxErrorStringLength || truncateErrorString(wire) != "4294967295:"+strings.Repeat("x", maxErrorStringLength-11) {
		t.Fatal("prefix must count against the length limit")
	}
	for _, s := range []string{"hello", ":bad", "1x:bad", "+2:oops", "-9:xx", "4294967296:overflow", "99999999999999999999999999:"} {
		e.Reason = s
		maybeExtractQuicErrorCode(e)
		if e.internal != qIETFGQUICErrorMissing || e.Reason != s {
			t.Fatalf("extracted from %q", s)
		}
	}
}

func TestAckTruncation(t *testing.T) {
	q := newQuicFramer()
	a := &ackFrame{largestAcked: 100, packets: packetNumberQueue{{1, 3}, {5, 7}, {64, 70}, {99, 101}}, ackDelayTime: time.Second, ecnCounters: &ecnCounts{1, 2, 3}}
	f := a.quicFrame()
	lo, hi := q.getMinAckFrameSize(a), q.getIETFAckFrameSize(a)
	for n := 0; n <= hi+1; n++ {
		size := q.getSerializedFrameLength(&f, n, true, true)
		if n < lo {
			if size != 0 {
				t.Fatal(n, size)
			}
			continue
		}
		w := newWriter(make([]byte, size))
		if !q.appendIETFAckFrameAndTypeByte(a, &w) {
			t.Fatal(n, size)
		}
		r := newReader(w.Data())
		if err := q.collectIETFFrameData(&r, application, func(f quicFrame) error {
			if largestAcked(f.ackFrame) != largestAcked(a) || *f.ackFrame.ecnCounters != *a.ecnCounters {
				t.Fatal("truncated ack", n)
			}
			return nil
		}); err != nil {
			t.Fatal(n, err)
		}
	}
}

func TestIntervalSet(t *testing.T) {
	var s intervalSet
	var flags [100]bool
	rng := rand.New(rand.NewSource(15))
	for i := 0; i < 2048; i++ {
		lo, hi := uint64(rng.Intn(101)), uint64(rng.Intn(101))
		if lo > hi {
			lo, hi = hi, lo
		}
		add := rng.Intn(2) == 1
		if add {
			s.addOptimizedForAppend(lo, hi)
		} else {
			s.difference(lo, hi)
		}
		for j := lo; j < hi; j++ {
			flags[j] = add
		}
		var holes [100]bool
		missing := s
		missing.complement(0, 100)
		for _, v := range missing {
			for j := v.lo; j < v.hi; j++ {
				holes[j] = true
			}
		}
		for j, v := range flags {
			if s.contains(uint64(j)) != v || holes[j] == v {
				t.Fatalf("iteration %d position %d spans %v", i, j, s)
			}
		}
	}
}

// A recording visitor for codec tests. Live sessions consume ranges in
// wire order and never allocate a list of the peer's ACK blocks.
type collectingFrameVisitor struct {
	*quicConnection
	visit func(quicFrame) bool
	ack   *ackFrame
}

func (v *collectingFrameVisitor) onStreamFrame(frame streamFrame) bool {
	return v.visit(frame.quicFrame())
}

func (v *collectingFrameVisitor) onPaddingFrame(frame paddingFrame) bool {
	return v.visit(frame.quicFrame())
}

func (v *collectingFrameVisitor) onRSTStreamFrame(frame rstStreamFrame) bool {
	return v.visit(frame.quicFrame())
}

func (v *collectingFrameVisitor) onConnectionCloseFrame(frame ConnectionError) bool {
	return v.visit(frame.quicFrame())
}

func (v *collectingFrameVisitor) onWindowUpdateFrame(frame windowUpdateFrame) bool {
	return v.visit(frame.quicFrame())
}

func (v *collectingFrameVisitor) onMaxStreamsFrame(frame maxStreamsFrame) bool {
	return v.visit(frame.quicFrame())
}

func (v *collectingFrameVisitor) onPingFrame(frame pingFrame) bool {
	return v.visit(frame.quicFrame())
}

func (v *collectingFrameVisitor) onBlockedFrame(frame blockedFrame) bool {
	return v.visit(frame.quicFrame())
}

func (v *collectingFrameVisitor) onStreamsBlockedFrame(frame streamsBlockedFrame) bool {
	return v.visit(frame.quicFrame())
}

func (v *collectingFrameVisitor) onNewConnectionIDFrame(frame newConnectionIDFrame) bool {
	return v.visit(frame.quicFrame())
}

func (v *collectingFrameVisitor) onRetireConnectionIDFrame(frame retireConnectionIDFrame) bool {
	return v.visit(frame.quicFrame())
}

func (v *collectingFrameVisitor) onNewTokenFrame(frame newTokenFrame) bool {
	return v.visit(frame.quicFrame())
}

func (v *collectingFrameVisitor) onStopSendingFrame(frame stopSendingFrame) bool {
	return v.visit(frame.quicFrame())
}

func (v *collectingFrameVisitor) onPathChallengeFrame(frame pathChallengeFrame) bool {
	return v.visit(frame.quicFrame())
}

func (v *collectingFrameVisitor) onPathResponseFrame(frame pathResponseFrame) bool {
	return v.visit(frame.quicFrame())
}

func (v *collectingFrameVisitor) onDatagramFrame(frame datagramFrame) bool {
	return v.visit(frame.quicFrame())
}

func (v *collectingFrameVisitor) onCryptoFrame(frame cryptoFrame) bool {
	return v.visit(frame.quicFrame())
}

func (v *collectingFrameVisitor) onHandshakeDoneFrame(frame handshakeDoneFrame) bool {
	return v.visit(frame.quicFrame())
}

func (v *collectingFrameVisitor) onAckFrequencyFrame(frame ackFrequencyFrame) bool {
	return v.visit(frame.quicFrame())
}

func (v *collectingFrameVisitor) onImmediateAckFrame(frame immediateAckFrame) bool {
	return v.visit(immediateAckFrame{}.quicFrame())
}

func (v *collectingFrameVisitor) onAckFrameStart(largestAcked uint64, delay time.Duration) bool {
	v.ack = &ackFrame{largestAcked: largestAcked, ackDelayTime: delay}
	return true
}

func (v *collectingFrameVisitor) onAckRange(start, end uint64) bool {
	v.ack.packets = append(v.ack.packets, interval{start, end})
	return true
}

func (v *collectingFrameVisitor) onAckFrameEnd(_ uint64, counts *ecnCounts) bool {
	a := v.ack
	for i, j := 0, len(a.packets)-1; i < j; i, j = i+1, j-1 {
		a.packets[i], a.packets[j] = a.packets[j], a.packets[i]
	}
	a.ecnCounters = counts
	return v.visit(a.quicFrame())
}

func (q *quicFramer) collectIETFFrameData(r *dataReader, level encryptionLevel, visit func(quicFrame) error) error {
	framer := *q
	framer.currentFrameType, framer.previousFrameType = 0, 0
	conn := &quicConnection{framer: &framer, lastReceivedPacketInfo: receivedPacketInfo{decrypted: true}}
	h := (&packetCreator{framer: &framer}).fillPacketHeader(level, 2)
	framer.visitor = &collectingFrameVisitor{quicConnection: conn, visit: func(f quicFrame) bool {
		conn.closeWithError(visit(f), sendConnectionClosePacket)
		return conn.err == nil
	}}
	framer.processIETFFrameData(r, &h, level)
	return conn.err
}

// Inject a complete ACK into the same visitor used by processPacket.
func (s *Session) onAckFrame(level encryptionLevel, packetNumber uint64, frame *ackFrame, receipt, now time.Time) error {
	s.setTestTime(now)
	s.lastReceivedPacketInfo = receivedPacketInfo{decryptedLevel: level, packetNumber: packetNumber, receiptTime: receipt}
	s.idleNetworkDetector.onPacketReceived(receipt)
	m := &s.uberReceivedPacketManager.receivedPacketManagers[getPacketNumberSpace(level)]
	if m.isAwaitingPacket(packetNumber) {
		m.recordPacketReceived(&packetHeader{packetNumber: packetNumber}, receipt)
	}
	s.framer.currentFrameType = fAck
	defer func() { s.framer.currentFrameType = 0 }()
	if !s.onAckFrameStart(largestAcked(frame), frame.ackDelayTime) {
		return s.err
	}
	for i := len(frame.packets) - 1; i >= 0; i-- {
		s.onAckRange(frame.packets[i].lo, frame.packets[i].hi)
	}
	if !s.onAckFrameEnd(frame.packets.min(), frame.ecnCounters) && s.err == nil {
		return newConnectionCloseFrame(qInvalidAckData, 0, "ACK rejected", fAck)
	}
	return s.err
}

func TestAckVisitorValidationBeforeBlockCount(t *testing.T) {
	s := activeTestSession(t)
	s.lastReceivedPacketInfo = receivedPacketInfo{decrypted: true, decryptedLevel: application, packetNumber: 1, receiptTime: s.stats.start}
	// The sender has not sent packet 8. No ACK blocks follow the delay.
	r := newReader([]byte{byte(fAckECN), 8, 0})
	s.framer.processIETFFrameData(&r, &packetHeader{form: ietfShortHeaderPacket}, application)
	err := s.err
	ce, ok := err.(*ConnectionError)
	if !ok || ce.internal != qInvalidAckData || ce.FrameType != fAckECN || ce.Reason != "Largest observed too high." {
		t.Fatalf("visitor error lost to frame decoder: %#v", err)
	}
}

func TestAckVisitorDoesNotCommitTruncatedRanges(t *testing.T) {
	s := activeTestSession(t)
	at := s.stats.start
	for n := uint64(1); n <= 3; n++ {
		s.sentPacketManager.sendTestPacket(n, application, at, 1200, []quicFrame{pingFrame{}.quicFrame()}, false)
	}
	s.idleNetworkDetector.onPacketReceived(at.Add(20 * time.Millisecond))
	s.lastReceivedPacketInfo = receivedPacketInfo{decrypted: true, decryptedLevel: application, packetNumber: 1, receiptTime: s.idleNetworkDetector.timeOfLastReceivedPacket}
	// The first block [3,4) is followed by the gap and a missing second block.
	r := newReader([]byte{byte(fAck), 3, 0, 1, 0, 0})
	s.framer.processIETFFrameData(&r, &packetHeader{form: ietfShortHeaderPacket}, application)
	err := s.err
	ce, ok := err.(*ConnectionError)
	if !ok || ce.internal != qInvalidAckData || ce.Reason != "Unable to read ack block value." {
		t.Fatalf("unexpected truncated ACK error: %#v", err)
	}
	if s.sentPacketManager.rttStats.smoothedRTT != 20*time.Millisecond || len(s.sentPacketManager.packetsAcked) != 1 || s.sentPacketManager.packetsAcked[0].packetNumber != 3 {
		t.Fatal("OnAckFrameStart or OnAckRange did not run in wire order")
	}
	if s.sentPacketManager.unackedPackets.bytesInFlight != 3600 || s.sentPacketManager.oneRTTPacketAcked || s.largestSeenPacketsWithAck[applicationData] != noPacketNumber {
		t.Fatal("OnAckFrameEnd ran on an incomplete frame")
	}
}

func TestUnexpectedFrameUsesLastParsedType(t *testing.T) {
	q := newQuicFramer()
	r := newReader([]byte{byte(fPing), byte(fStream)})
	err := q.collectIETFFrameData(&r, initial, func(quicFrame) error { return nil })
	ce, ok := err.(*ConnectionError)
	if !ok || ce.internal != qProtocolViolation || ce.FrameType != fPing {
		t.Fatalf("unexpected frame type before current frame is assigned: %#v", err)
	}
}

func TestAckTruncationAtBlockCountBoundary(t *testing.T) {
	for _, blocks := range []int{63, 64, 65} {
		q := newQuicFramer()
		a := &ackFrame{ecnCounters: &ecnCounts{ect0: 64, ect1: 65536, ce: 1}}
		for i := 0; i <= blocks; i++ {
			n := uint64(1 + i*2)
			a.packets.add(n)
			a.largestAcked = n
		}
		full := q.getIETFAckFrameSize(a)
		w := newWriter(make([]byte, full-2))
		ok := q.appendIETFAckFrameAndTypeByte(a, &w)
		if blocks == 64 {
			if ok || q.detailedError != "ACK frame truncation fails" {
				t.Fatalf("rewrote a two-byte count as one byte, ok %v detail %q", ok, q.detailedError)
			}
			continue
		}
		if !ok || w.Remaining() != 0 {
			t.Fatalf("blocks %d, detail %q, remaining %d", blocks, q.detailedError, w.Remaining())
		}
		r := newReader(w.Data())
		err := q.collectIETFFrameData(&r, application, func(f quicFrame) error {
			if len(f.ackFrame.packets) != blocks || f.ackFrame.packets.min() != 3 || *f.ackFrame.ecnCounters != *a.ecnCounters {
				t.Fatalf("blocks %d decoded %+v", blocks, f.ackFrame)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestFrameWriteFailureAtFieldBoundary(t *testing.T) {
	for _, tt := range []struct {
		frame  quicFrame
		room   int
		detail string
	}{
		{stopSendingFrame{streamID: 1, ietfErrorCode: 64}.quicFrame(), 2, "Can not write application error code"},
		{windowUpdateFrame{streamID: 5, maxData: 4096}.quicFrame(), 2, "Can not write MAX_STREAM_DATA byte-offset"},
		{newConnectionIDFrame{sequenceNumber: 3, retirePriorTo: 1, connectionID: "abcd"}.quicFrame(), 8, "Can not write New Connection ID Reset Token"},
		{streamFrame{streamID: 1, offset: 65, dataLength: 1, dataBuffer: []byte{1}}.quicFrame(), 3, "Writing data offset failed."},
		{(&ackFrame{}).quicFrame(), 20, "Malformed ack frame"},
	} {
		q := newQuicFramer()
		w := newWriter(make([]byte, tt.room))
		if q.appendIETFFrames([]quicFrame{tt.frame}, &w) != 0 || q.detailedError != tt.detail {
			t.Fatalf("type %#x room %d got %q, want %q", tt.frame.typ, tt.room, q.detailedError, tt.detail)
		}
	}
}

// Session tests inject stream frames without constructing a datagram or
// modifying the received packet manager.
func (s *Session) processFrame(_ encryptionLevel, frame quicFrame, now time.Time) error {
	s.setTestTime(now)
	switch frame.typ {
	case frameStream:
		s.framer.currentFrameType = fStream
		s.onStreamFrame(frame.streamFrame)
	case frameRSTStream:
		s.framer.currentFrameType = fRSTStream
		frame.rstStreamFrame.errorCode = ietfResetStreamErrorCodeToRSTStreamErrorCode(frame.rstStreamFrame.ietfErrorCode)
		s.onRSTStream(*frame.rstStreamFrame)
	case frameStopSending:
		s.framer.currentFrameType = fStopSending
		frame.stopSendingFrame.errorCode = ietfResetStreamErrorCodeToRSTStreamErrorCode(frame.stopSendingFrame.ietfErrorCode)
		s.onStopSendingFrame(frame.stopSendingFrame)
	case frameWindowUpdate:
		s.framer.currentFrameType = fMaxStreamData
		s.onWindowUpdateFrame(frame.windowUpdateFrame)
	default:
		panic("unexpected test frame")
	}
	s.framer.currentFrameType = 0
	return s.err
}

func (q *quicFramer) discard(level encryptionLevel) {
	q.encrypter[level] = nil
	q.decrypter[level] = nil
}

func TestMalformedOutgoingACK(t *testing.T) {
	q := newQuicFramer()
	if n := q.getSerializedFrameLength(&quicFrame{typ: frameAck}, 512, true, true); n != 0 || q.errorCode != qInternalError {
		t.Fatalf("null ACK length=%d error=%v", n, q.errorCode)
	}
	for _, packets := range []packetNumberQueue{nil, {{5, 10}}, {{5, 12}}} {
		frame := ackFrame{largestAcked: 10, packets: packets}
		w := newWriter(make([]byte, 32))
		if n := q.getIETFAckFrameSize(&frame); n != 3 {
			t.Fatalf("bad ACK measured %d", n)
		}
		if q.appendIETFAckFrameAndTypeByte(&frame, &w) || q.detailedError != "Malformed ack frame" || !bytes.Equal(w.Data(), []byte{byte(fAck), 10, 0}) {
			t.Fatalf("ACK encoded %x, error %q", w.Data(), q.detailedError)
		}
	}
}

func TestFramePayloadLengthAndProducer(t *testing.T) {
	for _, f := range []quicFrame{
		streamFrame{dataBuffer: []byte("abextra"), dataLength: 2}.quicFrame(),
		cryptoFrame{dataBuffer: []byte("abextra"), dataLength: 2}.quicFrame(),
	} {
		q := newQuicFramer()
		length := &f.streamFrame.dataLength
		if f.typ == frameCrypto {
			length = &f.cryptoFrame.dataLength
		}
		if wire := encodeTestFrame(t, q, f, true); !bytes.HasSuffix(wire, []byte("ab")) {
			t.Fatalf("frame %#x encoded %x", f.typ, wire)
		}
		*length = 8
		w := newWriter(make([]byte, 32))
		if q.appendIETFFrames([]quicFrame{f}, &w) != 0 || q.detailedError != "Writing frame data failed." {
			t.Fatalf("frame %#x accepted short buffer", f.typ)
		}
		q.dataProducer = &Session{}
		*length = 2
		w = newWriter(make([]byte, 32))
		if q.appendIETFFrames([]quicFrame{f}, &w) != 0 || q.detailedError != "Writing frame data from producer failed." {
			t.Fatalf("frame %#x bypassed producer", f.typ)
		}
	}
}

func TestControlFrameCopiesKeepTheirID(t *testing.T) {
	for _, frame := range sampleFrames() {
		switch frame.typ {
		case frameRSTStream, frameWindowUpdate, frameBlocked, frameStreamsBlocked, frameMaxStreams,
			framePing, frameStopSending, frameNewConnectionID, frameRetireConnectionID,
			frameHandshakeDone, frameAckFrequency, frameNewToken:
		default:
			continue
		}
		setControlFrameID(7, &frame)
		sent := copyRetransmittableControlFrame(frame)
		retransmitted := copyQuicFrame(sent)
		// Acking the manager's entry must not retire the packet copies.
		setControlFrameID(0, &frame)
		if getControlFrameID(&frame) != 0 || getControlFrameID(&sent) != 7 || getControlFrameID(&retransmitted) != 7 {
			t.Fatalf("lost control ID for frame %d", frame.typ)
		}
		setControlFrameID(0, &sent)
		if getControlFrameID(&retransmitted) != 7 {
			t.Fatalf("retransmission shares frame %d", frame.typ)
		}
	}
}

func TestControlFrameWireTypes(t *testing.T) {
	q := newQuicFramer()
	for _, tt := range []struct {
		frame quicFrame
		want  []byte
	}{
		{windowUpdateFrame{streamID: getInvalidStreamID(), maxData: 10}.quicFrame(), []byte{byte(fMaxData), 10}},
		{windowUpdateFrame{streamID: 0, maxData: 10}.quicFrame(), []byte{byte(fMaxStreamData), 0, 10}},
		{blockedFrame{streamID: getInvalidStreamID(), offset: 10}.quicFrame(), []byte{byte(fDataBlocked), 10}},
		{blockedFrame{streamID: 4, offset: 10}.quicFrame(), []byte{byte(fStreamDataBlocked), 4, 10}},
		{maxStreamsFrame{streamCount: 7}.quicFrame(), []byte{byte(fMaxStreamsBidirectional), 7}},
		{maxStreamsFrame{streamCount: 7, unidirectional: true}.quicFrame(), []byte{byte(fMaxStreamsUnidirectional), 7}},
		{streamsBlockedFrame{streamCount: 1}.quicFrame(), []byte{byte(fStreamsBlockedBidirectional), 1}},
		{streamsBlockedFrame{streamCount: 1, unidirectional: true}.quicFrame(), []byte{byte(fStreamsBlockedUnidirectional), 1}},
	} {
		if got := encodeTestFrame(t, q, tt.frame, true); !bytes.Equal(got, tt.want) {
			t.Fatalf("encoded %x want %x", got, tt.want)
		}
	}
}

func TestTransportCloseRetainsStreamFlags(t *testing.T) {
	for typ := byte(fStream); typ < byte(fStream)+8; typ++ {
		s := activeTestSession(t)
		st := s.createStream(0)
		st.sequencer.closeOffset = 0
		s.lastReceivedPacketInfo = receivedPacketInfo{decrypted: true, decryptedLevel: application, packetNumber: 1, receiptTime: s.stats.start}
		data := []byte{typ, 0}
		if typ&4 != 0 {
			data = append(data, 0)
		}
		if typ&2 != 0 {
			data = append(data, 1)
		}
		data = append(data, 1)
		r := newReader(data)
		s.framer.processIETFFrameData(&r, &packetHeader{form: ietfShortHeaderPacket}, application)
		err := s.err
		ce, ok := err.(*ConnectionError)
		if !ok || ce.internal != qStreamDataBeyondCloseOffset || ce.FrameType != uint64(typ) {
			t.Fatalf("type %#x: %#v", typ, err)
		}
	}
}

func TestVisitorCloseFrameType(t *testing.T) {
	for _, tc := range []struct {
		err  *ConnectionError
		want uint64
	}{
		{&ConnectionError{}, fCrypto},
		{&ConnectionError{Remote: true, FrameType: fAck}, fAck},
		{&ConnectionError{Application: true}, 0},
	} {
		before := tc.err.FrameType
		r := newReader([]byte{byte(fCrypto), 0, 1, 1})
		var q quicFramer
		err := q.collectIETFFrameData(&r, initial, func(quicFrame) error { return tc.err })
		e, ok := err.(*ConnectionError)
		if !ok || e.FrameType != tc.want || tc.err.FrameType != before {
			t.Fatalf("visitor %#v returned %#v, want type %#x", tc.err, err, tc.want)
		}
	}
}
