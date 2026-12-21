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
	if n, _ := s.sendCryptoData(nil, handshake, 1, 0, notRetransmission); n != 0 {
		t.Fatal(n)
	}
	if e, ok := s.err.(*ConnectionError); !ok || e.internal != qMissingWriteKeys || e.Reason != "Try to send crypto data with missing keys of encryption level: ENCRYPTION_HANDSHAKE" || e.FrameType != fCrypto {
		t.Fatal("missing keys", s.err)
	}
}

func TestCryptoStreamWriteInPacketScope(t *testing.T) {
	h := initialTestHandshaker(t)
	s := h.session
	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	if err := h.AddHandshakeData(boringEncryptionLevel(initial), []byte("initial")); err != nil {
		t.Fatal(err)
	}
	if !s.packetCreator.hasPendingFrames() || h.state != handshakeStart || s.cryptoStream.hasBufferedCryptoFrames() {
		t.Fatal("Initial did not enter the active packet")
	}
	if err := h.SetWriteSecret(boringEncryptionLevel(handshake), tlsAES128GCMSHA256, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if s.packetCreator.hasPendingFrames() || !f.coalesced.containsPacketOfEncryptionLevel(initial) {
		t.Fatal("switch did not serialize pending Initial")
	}
	if err := h.AddHandshakeData(boringEncryptionLevel(handshake), []byte("handshake")); err != nil {
		t.Fatal(err)
	}
	if h.state != handshakeProcessed || h.oneRTTKeysAvailable() || s.packetCreator.hasPendingFrames() || !f.coalesced.containsPacketOfEncryptionLevel(handshake) {
		t.Fatal("Handshake not serialized immediately")
	}
	if err := h.FlushFlight(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.flush(); err != nil {
		t.Fatal(err)
	}
	if !h.initialKeysDropped || s.framer.encrypter[initial] != nil || s.framer.decrypter[initial] != nil {
		t.Fatal("Initial keys not dropped")
	}
	if err := h.onHandshakeDoneReceived(s.stats.start); err == nil {
		t.Fatal("HANDSHAKE_DONE before handshake completion")
	}
	h.state = handshakeComplete
	for i := 0; i < 2; i++ {
		if err := h.onHandshakeDoneReceived(s.stats.start); err != nil {
			t.Fatal(err)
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
	if err := h.SetWriteSecret(boringEncryptionLevel(handshake), tlsAES128GCMSHA256, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	s.framer.isProcessingPacket = true
	if err := h.AddHandshakeData(boringEncryptionLevel(handshake), []byte("finished")); err != nil {
		t.Fatal(err)
	}
	b := &s.cryptoStream.substreams[handshakeData].sendBuffer
	if b.streamBytesWritten != 0 || b.streamBytesOutstanding != 0 || !s.cryptoStream.hasBufferedCryptoFrames() || s.packetCreator.hasPendingFrames() || f.coalesced.length != 0 {
		t.Fatal("handshake data consumed before leaving the packet callback")
	}
	s.framer.isProcessingPacket = false
	s.onCanWrite(&f)
	if b.streamBytesWritten != 8 || b.streamBytesOutstanding != 8 || s.cryptoStream.hasBufferedCryptoFrames() || !f.coalesced.containsPacketOfEncryptionLevel(handshake) {
		t.Fatal("missing handshake data after the callback")
	}
	if wire, err := f.flush(); err != nil || len(wire) == 0 {
		t.Fatal("handshake flush", err)
	}
}

func TestCryptoStreamFlushesAckWhenPaced(t *testing.T) {
	h := initialTestHandshaker(t)
	s := h.session
	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	if err := h.SetWriteSecret(boringEncryptionLevel(handshake), tlsAES128GCMSHA256, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	m := &s.uberReceivedPacketManager.receivedPacketManagers[handshakeData]
	m.recordPacketReceived(&packetHeader{packetNumber: 1}, s.stats.start)
	m.ackTimeout = s.stats.start.Add(time.Millisecond)
	s.sendAlarm().set(s.stats.start.Add(time.Second))
	if err := h.AddHandshakeData(boringEncryptionLevel(handshake), []byte("finished")); err != nil {
		t.Fatal(err)
	}
	// ConsumeCryptoData ends with FlushCurrentPacket outside Initial,
	// even if pacing only allowed the opportunistic ACK.
	if !s.cryptoStream.hasBufferedCryptoFrames() || s.packetCreator.hasPendingFrames() || !f.coalesced.containsPacketOfEncryptionLevel(handshake) {
		t.Fatal("expected a serialized ACK and buffered CRYPTO data")
	}
	if wire, err := f.flush(); err != nil || len(wire) == 0 {
		t.Fatal("ACK flush", err)
	}
}

func TestCryptoStreamInitialFlight(t *testing.T) {
	for _, length := range []int{2048, 5000} {
		newFlight := func() *Session {
			s := initialTestHandshaker(t).session
			s.setMaxPacketLength(1250)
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
			wire, err := single.quicConnection.onCanWrite(make([]byte, maxOutgoingPacketSize), single.stats.start)
			if err != nil || len(wire) == 0 || len(want) == maxPacketsPerBatch {
				t.Fatalf("single packet %d, CRYPTO length %d: %v", len(want), length, err)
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
				last, err := s.quicConnection.onCanWrite(w.buffer[:], s.stats.start)
				if err != nil {
					t.Fatal(err)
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
				if sent < len(want) && (sub.middle.empty() || !s.flusher.continuing) {
					t.Fatal("lost the remaining middle of the ClientHello")
				}
			}
			b := &sub.sendBuffer
			if !sub.middle.empty() || b.streamBytesWritten != uint64(length) || b.streamBytesOutstanding != uint64(length) {
				t.Fatal("incomplete flight", sub.middle, b.streamBytesWritten, b.streamBytesOutstanding)
			}
		}
	}
}

func TestCryptoStreamPartialInitialAccounting(t *testing.T) {
	s := initialTestHandshaker(t).session
	s.setMaxPacketLength(1250)
	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	const length = 2048
	if err := s.cryptoStream.writeCryptoData(initial, make([]byte, length)); err != nil {
		t.Fatal(err)
	}
	first := f.coalesced.initialPacket
	if first == nil || len(first.retransmittableFrames) != 2 {
		t.Fatal("missing split Initial")
	}
	sub := &s.cryptoStream.substreams[initialData]
	b := &sub.sendBuffer
	middle := sub.middle
	written := first.retransmittableFrames[0].length + first.retransmittableFrames[1].length
	if written == 0 || written >= length || b.streamBytesWritten != written || b.streamBytesOutstanding != written || written+middle.length() != length {
		t.Fatal("first datagram consumption", written, b.streamBytesWritten, b.streamBytesOutstanding, middle)
	}
	if wire, err := f.flush(); err != nil || len(wire) == 0 {
		t.Fatal("first datagram", err)
	}
	for _, frame := range first.retransmittableFrames {
		if !s.cryptoStream.onCryptoFrameAcked(initial, frame, 0) {
			t.Fatal("first datagram ACK", frame)
		}
	}
	if b.streamBytesOutstanding != 0 || !s.cryptoStream.hasBufferedCryptoFrames() {
		t.Fatal("unsent middle counted as outstanding")
	}
	f = s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	s.alarms.deadlines[sendSlot] = s.stats.start.Add(time.Second)
	s.cryptoStream.writeBufferedCryptoFrames(&f)
	if b.streamBytesWritten != written || sub.middle != middle {
		t.Fatal("blocked middle was consumed")
	}
	s.alarms.deadlines[sendSlot] = time.Time{}
	s.cryptoStream.writeBufferedCryptoFrames(&f)
	if b.streamBytesWritten != length || b.streamBytesOutstanding != middle.length() || s.cryptoStream.hasBufferedCryptoFrames() {
		t.Fatal("resumed middle consumption")
	}
	if wire, err := f.flush(); err != nil || len(wire) == 0 {
		t.Fatal("second datagram", err)
	}
	if !s.cryptoStream.onCryptoFrameAcked(initial, frameRecord{offset: middle.lo, length: middle.length()}, 0) ||
		b.streamBytesOutstanding != 0 || b.size() != 0 {
		t.Fatal("middle ACK did not release all data")
	}
}

func TestCryptoStreamRetryAfterSplitInitial(t *testing.T) {
	s := initialTestHandshaker(t).session
	s.setMaxPacketLength(1250)
	s.replaceInitialServerConnectionID(connectionID(unhex(t, "8394c8f03e515708")))
	const length = 2048
	buf := &s.cryptoStream.substreams[initialData].sendBuffer
	buf.saveStreamData(make([]byte, length))
	for i := 0; i < 2; i++ {
		f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
		s.cryptoStream.writeBufferedCryptoFrames(&f)
		if wire, err := f.flush(); err != nil || len(wire) == 0 {
			t.Fatal("original Initial", i, err)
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
	if ok, err := s.framer.processRetryPacket(&r, &h); err != nil || !ok || !s.stats.retryPacketProcessed {
		t.Fatal("Retry", ok, err)
	}
	if pending := buf.nextPendingRetransmission(); pending.offset != 0 || pending.length != length {
		t.Fatal("Retry did not combine all ranges", pending)
	}
	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	s.cryptoStream.writePendingCryptoRetransmission(&f)
	p := f.coalesced.initialPacket
	if p == nil || len(p.retransmittableFrames) != 2 {
		t.Fatal("Retry did not split into first and last CRYPTO frames")
	}
	head, tail := p.retransmittableFrames[0], p.retransmittableFrames[1]
	middle := interval{head.length, tail.offset}
	if head.offset != 0 || head.length < 55 || head.length > 86 || tail.offset+tail.length != length ||
		len(buf.pendingRetransmissions) != 1 || buf.pendingRetransmissions[0] != middle {
		t.Fatal("incorrect retransmission ranges", head, tail, buf.pendingRetransmissions)
	}
	if wire, err := f.flush(); err != nil || len(wire) == 0 {
		t.Fatal("first Retry datagram", err)
	}
	// The first packet's ACK can arrive before the writer gets another turn.
	for _, frame := range []frameRecord{tail, head} {
		if !s.cryptoStream.onCryptoFrameAcked(initial, frame, 0) {
			t.Fatal("Retry ACK", frame)
		}
	}
	if buf.streamBytesOutstanding != middle.length() || buf.streamBytesWritten != length {
		t.Fatal("Retry counted new bytes", buf.streamBytesOutstanding, buf.streamBytesWritten)
	}
	f = s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	s.alarms.deadlines[sendSlot] = s.stats.start.Add(time.Second)
	s.cryptoStream.writePendingCryptoRetransmission(&f)
	if len(buf.pendingRetransmissions) != 1 || buf.pendingRetransmissions[0] != middle {
		t.Fatal("paced middle consumed")
	}
	s.alarms.deadlines[sendSlot] = time.Time{}
	s.cryptoStream.writePendingCryptoRetransmission(&f)
	if wire, err := f.flush(); err != nil || len(wire) == 0 || buf.hasPendingRetransmission() {
		t.Fatal("middle Retry datagram", err, buf.pendingRetransmissions)
	}
	if !s.cryptoStream.onCryptoFrameAcked(initial, frameRecord{offset: middle.lo, length: middle.length()}, 0) ||
		buf.streamBytesOutstanding != 0 || buf.size() != 0 {
		t.Fatal("Retry middle ACK did not release the send buffer")
	}
}

func TestCryptoStreamRetransmitAcrossAckedHole(t *testing.T) {
	s := initialTestHandshaker(t).session
	s.setMaxPacketLength(1250)
	const length = 4096
	stream := &s.cryptoStream
	buf := &stream.substreams[initialData].sendBuffer
	buf.saveStreamData(make([]byte, length))
	buf.onStreamDataConsumed(length)
	lost := frameRecord{length: length}
	stream.onCryptoFrameLost(initial, lost)
	if !stream.onCryptoFrameAcked(initial, frameRecord{offset: 2048, length: 128}, 0) {
		t.Fatal("overlapping ACK")
	}
	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	if stream.retransmitData(&f, initial, lost, ptoRetransmission) {
		t.Fatal("PTO consumed the whole range in a single packet")
	}
	p := f.coalesced.initialPacket
	if p == nil || len(p.retransmittableFrames) != 2 {
		t.Fatal("missing split before ACKed hole")
	}
	first, last := p.retransmittableFrames[0], p.retransmittableFrames[1]
	if first.offset != 0 || last.offset+last.length != 2048 ||
		len(buf.pendingRetransmissions) != 2 ||
		buf.pendingRetransmissions[0] != (interval{first.length, last.offset}) ||
		buf.pendingRetransmissions[1] != (interval{2176, length}) {
		t.Fatal("PTO erased unsent CRYPTO data", first, last, buf.pendingRetransmissions)
	}
	if wire, err := f.flush(); err != nil || len(wire) == 0 {
		t.Fatal("PTO datagram", err)
	}
	for i := 0; i < 4 && buf.hasPendingRetransmission(); i++ {
		f = s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
		stream.writePendingCryptoRetransmission(&f)
		if wire, err := f.flush(); err != nil || len(wire) == 0 {
			t.Fatal("resumed retransmission", i, err)
		}
	}
	if buf.hasPendingRetransmission() || buf.streamBytesOutstanding != length-128 || buf.streamBytesWritten != length {
		t.Fatal("lost original offsets", buf.pendingRetransmissions, buf.streamBytesOutstanding, buf.streamBytesWritten)
	}
	if !stream.onCryptoFrameAcked(initial, lost, 0) || buf.streamBytesOutstanding != 0 || buf.size() != 0 {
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
	stream.onCryptoFrameLost(initial, frameRecord{length: uint64(len(data))})
	if !stream.onCryptoFrameAcked(initial, frameRecord{offset: 3, length: 4}, 0) {
		t.Fatal("partial ACK")
	}

	// WritePendingCryptoRetransmission continues with the next pending
	// interval when the first one fits, even in the same Initial packet.
	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.stats.start)
	stream.writePendingCryptoRetransmission(&f)
	wire, err := f.flush()
	if err != nil || len(wire) == 0 {
		t.Fatal("no Initial", err)
	}
	peer := testPeerFramer(s.framer)
	peer.decrypter[initial] = s.framer.encrypter[initial]
	h, plain, rest := readPacket(t, peer, wire)
	if h.getEncryptionLevel() != initial || len(rest) != 0 {
		t.Fatal("expected a single Initial packet")
	}
	var received [len(data)]byte
	r := newReader(plain)
	err = peer.collectIETFFrameData(&r, initial, func(frame quicFrame) error {
		if frame.typ == fCrypto {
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
	if !s.cryptoStream.onCryptoFrameAcked(initial, frameRecord{offset: 3, length: 4}, time.Millisecond) {
		t.Fatal("partial ACK")
	}
	s.cryptoStream.onCryptoFrameLost(initial, frameRecord{length: 12})
	if len(b.pendingRetransmissions) != 2 {
		t.Fatal(b.pendingRetransmissions)
	}
	s.cryptoStream.neuterStreamDataOfEncryptionLevel(initial)
	if b.streamBytesOutstanding != 0 || b.hasPendingRetransmission() || !b.bytesAcked.containsRange(0, 12) || b.size() != 0 {
		t.Fatal("pending CRYPTO range survived key discard", b)
	}
	seq := &s.cryptoStream.substreams[initialData].sequencer
	if _, err := seq.onCryptoFrame(quicFrame{offset: 6, data: []byte("tail")}); err != nil {
		t.Fatal(err)
	}
	s.discardOldDecryptionKey(initial)
	if seq.numBytesBuffered() != 4 {
		t.Fatal("key discard prematurely freed unread CRYPTO")
	}
}
