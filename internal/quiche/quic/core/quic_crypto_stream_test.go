package core

import (
	"bytes"
	"testing"
	"time"
)

func TestCryptoStreamEncryptionLevels(t *testing.T) {
	h := initialTestHandshaker(t)
	if l := boringEncryptionLevel(levelCount); l != boringEncryptionLevel(initial) || QuicEncryptionLevel(255) != initial {
		t.Fatal("unexpected invalid-level fallback")
	}
	for _, tc := range []struct {
		space packetNumberSpace
		level encryptionLevel
	}{
		{initialData, initial}, {handshakeData, handshake}, {applicationData, levelCount}, {spaceCount, levelCount},
	} {
		if level := h.getEncryptionLevelToSendCryptoDataOfSpace(tc.space); level != tc.level {
			t.Fatalf("%d: %s", tc.space, level)
		}
	}
	for level := initial; level < levelCount; level++ {
		if h.isCryptoFrameExpectedForEncryptionLevel(level) == (level == earlyData) {
			t.Fatal("unexpected CRYPTO legality", level)
		}
	}
	s := h.session
	s.framer.currentFrameType = fCrypto
	if n := s.sendCryptoData(handshake, 1, 0, notRetransmission); n != 0 {
		t.Fatal(n)
	}
	if e, ok := s.err.(*ConnectionError); !ok || e.internal != qMissingWriteKeys || e.Reason != "Try to send crypto data with missing keys of encryption level: ENCRYPTION_HANDSHAKE" || e.FrameType != fCrypto {
		t.Fatal("missing keys", s.err)
	}
}

func TestUnexpectedHandshakeDone(t *testing.T) {
	h := initialTestHandshaker(t)
	s := h.session
	s.framer.currentFrameType = fHandshakeDone
	h.onHandshakeDoneReceived(s.stats.start)
	if e, ok := s.err.(*ConnectionError); !ok || e.internal != qHandshakeFailed || e.FrameType != fHandshakeDone {
		t.Fatal("HANDSHAKE_DONE before handshake completion", s.err)
	}
}

func TestCryptoStreamWriteInPacketScope(t *testing.T) {
	h := initialTestHandshaker(t)
	s := h.session
	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	if !testQUICMethod.AddHandshakeData(h.SSL, boringEncryptionLevel(initial), []byte("initial")) {
		t.Fatal("AddHandshakeData failed")
	}
	if !s.packetCreator.hasPendingFrames() || h.state != handshakeStart || s.cryptoStream.hasBufferedCryptoFrames() {
		t.Fatal("Initial did not enter the active packet")
	}
	if !testQUICMethod.SetWriteSecret(h.SSL, boringEncryptionLevel(handshake), testAES128, make([]byte, 32)) {
		t.Fatal("SetWriteSecret failed")
	}
	if s.packetCreator.hasPendingFrames() || !f.conn.coalescedPacket.containsPacketOfEncryptionLevel(initial) {
		t.Fatal("switch did not serialize pending Initial")
	}
	if !testQUICMethod.AddHandshakeData(h.SSL, boringEncryptionLevel(handshake), []byte("handshake")) {
		t.Fatal("AddHandshakeData failed")
	}
	if h.state != handshakeProcessed || h.oneRTTKeysAvailable() || s.packetCreator.hasPendingFrames() || !f.conn.coalescedPacket.containsPacketOfEncryptionLevel(handshake) {
		t.Fatal("Handshake not serialized immediately")
	}
	if !testQUICMethod.FlushFlight(h.SSL) {
		t.Fatal("FlushFlight failed")
	}
	f.flush()
	if s.err != nil {
		t.Fatal(s.err)
	}
	if !h.initialKeysDropped || s.framer.encrypter[initial] != nil || s.framer.decrypter[initial] != nil {
		t.Fatal("Initial keys not dropped")
	}
	h.state = handshakeComplete
	for i := 0; i < 2; i++ {
		h.onHandshakeDoneReceived(s.stats.start)
		if s.err != nil {
			t.Fatal(s.err)
		}
		if h.state != handshakeConfirmed || !h.oneRTTKeysAvailable() || s.framer.encrypter[handshake] != nil {
			t.Fatal("handshake not confirmed")
		}
	}
}

func TestCryptoStreamDefersWhileProcessingWithInitialKeys(t *testing.T) {
	h := initialTestHandshaker(t)
	s := h.session
	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	if !testQUICMethod.SetWriteSecret(h.SSL, boringEncryptionLevel(handshake), testAES128, make([]byte, 32)) {
		t.Fatal("SetWriteSecret failed")
	}
	s.framer.isProcessingPacket = true
	if !testQUICMethod.AddHandshakeData(h.SSL, boringEncryptionLevel(handshake), []byte("finished")) {
		t.Fatal("AddHandshakeData failed")
	}
	b := &s.cryptoStream.substreams[handshakeData].sendBuffer
	if b.streamBytesWritten != 0 || b.streamBytesOutstanding != 0 || !s.cryptoStream.hasBufferedCryptoFrames() || s.packetCreator.hasPendingFrames() || f.conn.coalescedPacket.length != 0 {
		t.Fatal("handshake data consumed before leaving the packet callback")
	}
	s.framer.isProcessingPacket = false
	s.onCanWrite()
	if b.streamBytesWritten != 8 || b.streamBytesOutstanding != 8 || s.cryptoStream.hasBufferedCryptoFrames() || !f.conn.coalescedPacket.containsPacketOfEncryptionLevel(handshake) {
		t.Fatal("missing handshake data after the callback")
	}
	if wire := f.flush(); s.err != nil || len(wire) == 0 {
		t.Fatal("handshake flush", s.err)
	}
}

func TestCryptoStreamFlushesAckWhenPaced(t *testing.T) {
	h := initialTestHandshaker(t)
	s := h.session
	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	if !testQUICMethod.SetWriteSecret(h.SSL, boringEncryptionLevel(handshake), testAES128, make([]byte, 32)) {
		t.Fatal("SetWriteSecret failed")
	}
	m := &s.uberReceivedPacketManager.receivedPacketManagers[handshakeData]
	m.recordPacketReceived(&packetHeader{packetNumber: 1}, s.stats.start)
	m.ackTimeout = s.stats.start.Add(time.Millisecond)
	s.sendAlarm().set(s.stats.start.Add(time.Second))
	if !testQUICMethod.AddHandshakeData(h.SSL, boringEncryptionLevel(handshake), []byte("finished")) {
		t.Fatal("AddHandshakeData failed")
	}
	// ConsumeCryptoData ends with FlushCurrentPacket outside Initial,
	// even if pacing only allowed the opportunistic ACK.
	if !s.cryptoStream.hasBufferedCryptoFrames() || s.packetCreator.hasPendingFrames() || !f.conn.coalescedPacket.containsPacketOfEncryptionLevel(handshake) {
		t.Fatal("expected a serialized ACK and buffered CRYPTO data")
	}
	if wire := f.flush(); s.err != nil || len(wire) == 0 {
		t.Fatal("ACK flush", s.err)
	}
}

func TestCryptoStreamInitialFlight(t *testing.T) {
	for _, length := range []int{2048, 5000} {
		newFlight := func() *Session {
			s := initialTestHandshaker(t).session
			s.SetMaxPacketLength(1250)
			const cid = connectionID("serverid")
			s.replaceInitialServerConnectionID(cid)
			if err := s.installInitialCrypters(cid); err != nil {
				t.Fatal(err)
			}
			s.packetCreator.random.state = [4]uint64{1, 2, 3, 4}
			data := make([]byte, length)
			for i := range data {
				data[i] = byte(i)
			}
			s.cryptoStream.substreams[initialData].sendBuffer.saveStreamData(data)
			return s
		}

		// A writer that yields after each datagram must produce the same
		// Initial flight as one that accepts the whole write synchronously.
		single := newFlight()
		var want [][]byte
		for single.cryptoStream.hasBufferedCryptoFrames() {
			wire := single.quicConnection.captureOnCanWrite(single.stats.start)
			if single.err != nil || len(wire) == 0 || len(want) == maxPacketsPerBatch {
				t.Fatalf("single packet %d, CRYPTO length %d: %v", len(want), length, single.err)
			}
			want = append(want, wire)
		}

		// Leave only two slots on the first pass to exercise resumption
		// after the first and last parts of the ClientHello were sent.
		for _, used := range []int{0, maxPacketsPerBatch - 2} {
			s := newFlight()
			w := &chromiumPacketWriter{}
			s.writer = w
			for i := 0; i < used; i++ {
				w.appendPacket([]byte{0})
			}
			sub := &s.cryptoStream.substreams[initialData]
			for sent := 0; sent < len(want); {
				last := s.quicConnection.captureOnCanWrite(s.stats.start)
				if s.err != nil {
					t.Fatal(s.err)
				}
				n := len(want) - sent
				if n > maxPacketsPerBatch-used {
					n = maxPacketsPerBatch - used
				}
				if w.batch == nil || w.batch.count != used+n-1 {
					t.Fatalf("expected %d datagrams after %d for CRYPTO length %d", n, sent, length)
				}
				for i := 0; i < n; i++ {
					got := last
					if i+1 < n {
						got = w.batch.packet(used + i)
					}
					if !bytes.Equal(got, want[sent+i]) {
						t.Fatalf("datagram %d changed for CRYPTO length %d", sent+i, length)
					}
				}
				sent += n
				w.releaseBatch()
				used = 0
				if sent < len(want) && (s.packetCreator.pendingInitialCrypto.empty() || !s.hasPendingHandshake()) {
					t.Fatal("lost the remaining middle of the ClientHello")
				}
			}
			b := &sub.sendBuffer
			if !s.packetCreator.pendingInitialCrypto.empty() || b.streamBytesWritten != uint64(length) || b.streamBytesOutstanding != uint64(length) {
				t.Fatal("incomplete flight", s.packetCreator.pendingInitialCrypto, b.streamBytesWritten, b.streamBytesOutstanding)
			}
		}
	}
}

func TestCryptoStreamPartialInitialAccounting(t *testing.T) {
	s := initialTestHandshaker(t).session
	s.SetMaxPacketLength(1250)
	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	const length = 2048
	s.cryptoStream.writeCryptoData(initial, make([]byte, length))
	if s.err != nil {
		t.Fatal(s.err)
	}
	first := f.conn.coalescedPacket.initialPacket
	if first == nil || len(first.retransmittableFrames) != 2 {
		t.Fatal("missing split Initial")
	}
	sub := &s.cryptoStream.substreams[initialData]
	b := &sub.sendBuffer
	middle := s.packetCreator.pendingInitialCrypto
	written := uint64(first.retransmittableFrames[0].dataLength) + uint64(first.retransmittableFrames[1].dataLength)
	if written == 0 || written >= length || b.streamBytesWritten != written || b.streamBytesOutstanding != written || written+middle.length() != length {
		t.Fatal("first datagram consumption", written, b.streamBytesWritten, b.streamBytesOutstanding, middle)
	}
	if wire := f.flush(); s.err != nil || len(wire) == 0 {
		t.Fatal("first datagram", s.err)
	}
	for _, frame := range first.retransmittableFrames {
		if !s.cryptoStream.onCryptoFrameAcked(frame, 0) {
			t.Fatal("first datagram ACK", frame)
		}
	}
	if b.streamBytesOutstanding != 0 || !s.cryptoStream.hasBufferedCryptoFrames() {
		t.Fatal("unsent middle counted as outstanding")
	}
	f = s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	s.alarms.deadlines[sendSlot] = s.stats.start.Add(time.Second)
	s.cryptoStream.writeBufferedCryptoFrames()
	if b.streamBytesWritten != written || s.packetCreator.pendingInitialCrypto != middle {
		t.Fatal("blocked middle was consumed")
	}
	s.alarms.deadlines[sendSlot] = time.Time{}
	s.cryptoStream.writeBufferedCryptoFrames()
	if b.streamBytesWritten != length || b.streamBytesOutstanding != middle.length() || s.cryptoStream.hasBufferedCryptoFrames() {
		t.Fatal("resumed middle consumption")
	}
	if wire := f.flush(); s.err != nil || len(wire) == 0 {
		t.Fatal("second datagram", s.err)
	}
	if !s.cryptoStream.onCryptoFrameAcked(quicFrame{typ: frameCrypto, level: initial, offset: middle.lo, dataLength: uint16(middle.length())}, 0) ||
		b.streamBytesOutstanding != 0 || b.size() != 0 {
		t.Fatal("middle ACK did not release all data")
	}
}

func TestCryptoStreamRetryAfterSplitInitial(t *testing.T) {
	s := initialTestHandshaker(t).session
	s.SetMaxPacketLength(1250)
	s.replaceInitialServerConnectionID(connectionID(unhex(t, "8394c8f03e515708")))
	const length = 2048
	buf := &s.cryptoStream.substreams[initialData].sendBuffer
	buf.saveStreamData(make([]byte, length))
	for i := 0; i < 2; i++ {
		f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
		s.cryptoStream.writeBufferedCryptoFrames()
		if wire := f.flush(); s.err != nil || len(wire) == 0 {
			t.Fatal("original Initial", i, s.err)
		}
	}
	if buf.streamBytesWritten != length || buf.streamBytesOutstanding != length {
		t.Fatal("original flight incomplete")
	}
	// RFC 9001 A.4. A Retry requeues all Initial frames. The interval
	// set merges them back into one contiguous ClientHello.
	retry := unhex(t, "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba")
	r := newReader(retry)
	var h packetHeader
	if !s.framer.processIETFPacketHeader(&r, &h) {
		t.Fatal(s.framer.detailedError)
	}
	if ok := s.framer.processRetryPacket(&r, &h); s.err != nil || !ok || !s.stats.retryPacketProcessed {
		t.Fatal("Retry", ok, s.err)
	}
	if pending := buf.nextPendingRetransmission(); pending.offset != 0 || pending.length != length {
		t.Fatal("Retry did not combine all ranges", pending)
	}
	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	s.cryptoStream.writePendingCryptoRetransmission()
	p := f.conn.coalescedPacket.initialPacket
	if p == nil || len(p.retransmittableFrames) != 2 {
		t.Fatal("Retry did not split into first and last CRYPTO frames")
	}
	head, tail := p.retransmittableFrames[0], p.retransmittableFrames[1]
	middle := interval{uint64(head.dataLength), tail.offset}
	if head.offset != 0 || uint64(head.dataLength) < 55 || uint64(head.dataLength) > 86 || tail.offset+uint64(tail.dataLength) != length ||
		len(buf.pendingRetransmissions) != 1 || buf.pendingRetransmissions[0] != middle {
		t.Fatal("incorrect retransmission ranges", head, tail, buf.pendingRetransmissions)
	}
	if wire := f.flush(); s.err != nil || len(wire) == 0 {
		t.Fatal("first Retry datagram", s.err)
	}
	// The first packet's ACK can arrive before the writer gets another turn.
	for _, frame := range []quicFrame{tail, head} {
		if !s.cryptoStream.onCryptoFrameAcked(frame, 0) {
			t.Fatal("Retry ACK", frame)
		}
	}
	if buf.streamBytesOutstanding != middle.length() || buf.streamBytesWritten != length {
		t.Fatal("Retry counted new bytes", buf.streamBytesOutstanding, buf.streamBytesWritten)
	}
	f = s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	s.alarms.deadlines[sendSlot] = s.stats.start.Add(time.Second)
	s.cryptoStream.writePendingCryptoRetransmission()
	if len(buf.pendingRetransmissions) != 1 || buf.pendingRetransmissions[0] != middle {
		t.Fatal("paced middle consumed")
	}
	s.alarms.deadlines[sendSlot] = time.Time{}
	s.cryptoStream.writePendingCryptoRetransmission()
	if wire := f.flush(); s.err != nil || len(wire) == 0 || buf.hasPendingRetransmission() {
		t.Fatal("middle Retry datagram", s.err, buf.pendingRetransmissions)
	}
	if !s.cryptoStream.onCryptoFrameAcked(quicFrame{typ: frameCrypto, level: initial, offset: middle.lo, dataLength: uint16(middle.length())}, 0) ||
		buf.streamBytesOutstanding != 0 || buf.size() != 0 {
		t.Fatal("Retry middle ACK did not release the send buffer")
	}
}

func TestCryptoStreamRetransmitAcrossAckedHole(t *testing.T) {
	s := initialTestHandshaker(t).session
	s.SetMaxPacketLength(1250)
	const length = 4096
	stream := &s.cryptoStream
	buf := &stream.substreams[initialData].sendBuffer
	buf.saveStreamData(make([]byte, length))
	buf.onStreamDataConsumed(length)
	lost := quicFrame{typ: frameCrypto, level: initial, dataLength: length}
	stream.onCryptoFrameLost(lost)
	if !stream.onCryptoFrameAcked(quicFrame{typ: frameCrypto, level: initial, offset: 2048, dataLength: 128}, 0) {
		t.Fatal("overlapping ACK")
	}
	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	if stream.retransmitData(lost, ptoRetransmission) {
		t.Fatal("PTO consumed the whole range in a single packet")
	}
	p := f.conn.coalescedPacket.initialPacket
	if p == nil || len(p.retransmittableFrames) != 2 {
		t.Fatal("missing split before ACKed hole")
	}
	first, last := p.retransmittableFrames[0], p.retransmittableFrames[1]
	if first.offset != 0 || last.offset+uint64(last.dataLength) != 2048 ||
		len(buf.pendingRetransmissions) != 2 ||
		buf.pendingRetransmissions[0] != (interval{uint64(first.dataLength), last.offset}) ||
		buf.pendingRetransmissions[1] != (interval{2176, length}) {
		t.Fatal("PTO erased unsent CRYPTO data", first, last, buf.pendingRetransmissions)
	}
	if wire := f.flush(); s.err != nil || len(wire) == 0 {
		t.Fatal("PTO datagram", s.err)
	}
	for i := 0; i < 4 && buf.hasPendingRetransmission(); i++ {
		f = s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
		stream.writePendingCryptoRetransmission()
		if wire := f.flush(); s.err != nil || len(wire) == 0 {
			t.Fatal("resumed retransmission", i, s.err)
		}
	}
	if buf.hasPendingRetransmission() || buf.streamBytesOutstanding != length-128 || buf.streamBytesWritten != length {
		t.Fatal("lost original offsets", buf.pendingRetransmissions, buf.streamBytesOutstanding, buf.streamBytesWritten)
	}
	if !stream.onCryptoFrameAcked(lost, 0) || buf.streamBytesOutstanding != 0 || buf.size() != 0 {
		t.Fatal("overlap not released")
	}
}

func TestPendingCryptoRetransmissionAcrossAckedHole(t *testing.T) {
	s := initialTestHandshaker(t).session
	stream := &s.cryptoStream
	buf := &stream.substreams[initialData].sendBuffer
	const data = "abc123456789"
	buf.saveStreamData([]byte(data))
	buf.onStreamDataConsumed(uint64(len(data)))
	stream.onCryptoFrameLost(quicFrame{typ: frameCrypto, level: initial, dataLength: uint16(len(data))})
	if !stream.onCryptoFrameAcked(quicFrame{typ: frameCrypto, level: initial, offset: 3, dataLength: 4}, 0) {
		t.Fatal("partial ACK")
	}

	// WritePendingCryptoRetransmission continues with the next pending
	// interval when the first one fits, even in the same Initial packet.
	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	stream.writePendingCryptoRetransmission()
	wire := f.flush()
	if s.err != nil || len(wire) == 0 {
		t.Fatal("no Initial", s.err)
	}
	peer := testPeerFramer(s.framer)
	peer.decrypter[initial] = s.framer.encrypter[initial]
	h, plain, rest := readPacket(t, peer, wire)
	if h.getEncryptionLevel() != initial || len(rest) != 0 {
		t.Fatal("expected a single Initial packet")
	}
	var received [len(data)]byte
	r := newReader(plain)
	err := peer.collectIETFFrameData(&r, initial, func(frame quicFrame) error {
		if frame.typ == frameCrypto {
			if frame.offset > uint64(len(received)) || copy(received[frame.offset:], frame.data) != len(frame.data) {
				t.Fatal("unexpected CRYPTO range", frame.offset, len(frame.data))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(received[:]) != "abc\x00\x00\x00\x0056789" || stream.hasPendingCryptoRetransmission() || buf.streamBytesOutstanding != 8 {
		t.Fatalf("retransmitted %q, pending %v, outstanding %d", received, buf.pendingRetransmissions, buf.streamBytesOutstanding)
	}
}

func TestCryptoStreamNeutersOnlyOutstandingRanges(t *testing.T) {
	h := initialTestHandshaker(t)
	s := h.session
	b := &s.cryptoStream.substreams[initialData].sendBuffer
	b.saveStreamData([]byte("abc123456789"))
	b.onStreamDataConsumed(12)
	if !s.cryptoStream.onCryptoFrameAcked(quicFrame{typ: frameCrypto, level: initial, offset: 3, dataLength: 4}, time.Millisecond) {
		t.Fatal("partial ACK")
	}
	s.cryptoStream.onCryptoFrameLost(quicFrame{typ: frameCrypto, level: initial, dataLength: 12})
	if len(b.pendingRetransmissions) != 2 {
		t.Fatal(b.pendingRetransmissions)
	}
	s.cryptoStream.neuterStreamDataOfEncryptionLevel(initial)
	if b.streamBytesOutstanding != 0 || b.hasPendingRetransmission() || !b.bytesAcked.containsRange(0, 12) || b.size() != 0 {
		t.Fatal("pending CRYPTO range survived key discard", b)
	}
	seq := &s.cryptoStream.substreams[initialData].sequencer
	seq.onCryptoFrame(quicFrame{offset: 6, data: []byte("tail"), dataLength: 4})
	if s.err != nil {
		t.Fatal(s.err)
	}
	s.discardOldDecryptionKey(initial)
	if seq.numBytesBuffered() != 4 {
		t.Fatal("key discard prematurely freed unread CRYPTO")
	}
}
