package core

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"
)

func streamChecksum(b []byte) (sum uint64) {
	for _, c := range b {
		sum = sum*31 + uint64(c)
	}
	return
}

func TestSequencerBuffer(t *testing.T) {
	var rc referenceCases
	b := newStreamSequencerBuffer(8*8192 + 123)
	event := func(method int, off, n uint64, v byte) {
		t.Helper()
		var processed, checksum uint64
		code := qNoError
		switch method {
		case 0:
			processed, code, _ = b.onStreamData(off, bytes.Repeat([]byte{v}, int(n)))
		case 1:
			dst := make([]byte, n)
			bytesRead, result, _ := b.readv(dst)
			processed = uint64(bytesRead)
			code = result
			checksum = streamChecksum(dst[:processed])
		case 2:
			processed = uint64(bit(b.markConsumed(n)))
		case 3:
			processed = b.flushBufferedFrames()
		case 4:
			b.releaseWholeBuffer()
		case 5:
			view := b.peekRegion(off)
			if cap(view) != len(view) {
				t.Fatalf("region %d permits access beyond readable bytes", off)
			}
			processed = uint64(len(view))
			checksum = streamChecksum(view)
		}
		rc.check(fmt.Sprint("B ", method, " ", off, " ", n, " ", v), uint32(code), processed, checksum, b.totalBytesRead, b.numBytesBuffered, b.readableBytes(), b.nextExpectedByte(), len(b.blocks))
	}
	rnd := rand.New(rand.NewSource(890))
	event(0, 0, 0, 2)
	event(0, b.maxBufferCapacityBytes, 1, 1)
	for round := 0; round < 100; round++ {
		start := b.totalBytesRead
		block := uint64(rnd.Intn(2200) + 1000)
		for _, idx := range rnd.Perm(16) {
			pos := start + uint64(idx)*block
			event(0, pos, block+uint64(rnd.Intn(1000)), byte(idx+round))
			if rnd.Intn(3) == 0 {
				event(0, pos, block, 200)
			}
			if b.readableBytes() > 0 && rnd.Intn(2) == 0 {
				event(1, 0, uint64(rnd.Intn(1400)), 0)
			}
		}
		event(2, 0, b.readableBytes()+1, 0)
		event(2, 0, b.readableBytes()/5, 0)
		event(1, 0, b.readableBytes(), 0)
		if !b.empty() {
			t.Fatal("unconsumed")
		}
		event(0, b.totalBytesRead+5, 560, 3)
		event(3, 0, 0, 0)
		if round%4 == 0 {
			event(4, 0, 0, 0)
		}
	}
	// Cross both a final short block and the receive window boundary.
	// Just before each refill the live suffix may share a block with
	// the new prefix. Check offsets on each side of holes and consumed data.
	peek := func(off uint64) { event(5, off, 0, 0) }
	for round := 0; round < 100; round++ {
		start := b.totalBytesRead
		end := start + b.maxBufferCapacityBytes
		n := uint64(1 + rnd.Intn(int(b.maxBufferCapacityBytes)-1))
		event(0, start+n, b.maxBufferCapacityBytes-n, byte(round))
		peek(start + n)
		event(0, start, n, byte(round+1))
		peek(start)
		peek(start + blockSizeBytes - 1)
		peek(start + n)
		peek(end - 1)
		peek(end)
		event(2, 0, n, 0)
		peek(start)
		peek(start + n)
		peek(end - 1)
		event(0, end, n, byte(round+2))
		peek(end - 1)
		peek(end)
		peek(end + n - 1)
		peek(end + n)
		event(2, 0, b.maxBufferCapacityBytes, 0)
		peek(start + n)
	}
	rc.run(t, "bf7c0f291c11dde8616637370fffa5d627985edeafca7a6fdbd6fd83ea432131")
}

func readSendBuffer(b *streamSendBufferInlining, offset, length uint64) ([]byte, bool) {
	writer := newWriter(make([]byte, length))
	ok := b.writeStreamData(offset, length, &writer)
	return writer.Data(), ok
}

func TestStreamSendBuffer(t *testing.T) {
	var rc referenceCases
	var b streamSendBufferInlining
	event := func(method int, off, n uint64, v byte) {
		var processed, buffered uint64
		ok := true
		switch method {
		case 0:
			b.saveStreamData(bytes.Repeat([]byte{v}, int(n)))
		case 1:
			b.onStreamDataConsumed(n)
		case 2:
			processed, ok = b.onStreamDataAcked(off, n)
		case 3:
			b.onStreamDataLost(off, n)
		case 4:
			b.onStreamDataRetransmitted(off, n)
		case 5:
			var data []byte
			data, ok = readSendBuffer(&b, off, n)
			if ok {
				processed = streamChecksum(data)
			}
		}
		var next streamPendingRetransmission
		if b.hasPendingRetransmission() {
			next = b.nextPendingRetransmission()
		}
		for i := 0; i < b.size(); i++ {
			buffered += uint64(b.intervalDeque.container.At(i).slice.size())
		}
		rc.check(fmt.Sprint("D ", method, " ", off, " ", n, " ", v), bit(ok), processed, b.streamOffset, b.streamBytesWritten, b.streamBytesOutstanding, buffered, b.size(), next.offset, next.length)
	}
	rnd := rand.New(rand.NewSource(789))
	for i := 0; i < 75; i++ {
		start := b.streamOffset
		for j := 0; j < 4; j++ {
			event(0, 0, uint64(rnd.Intn(21000)+100), byte(i+j))
		}
		end := b.streamOffset
		event(1, 0, end-start, 0)
		for j := 0; j < 20; j++ {
			off := start + uint64(rnd.Intn(int(end-start)))
			n := min(end-off, uint64(rnd.Intn(6400)+1))
			if j < 4 {
				event(5, off, n, 0)
			}
			event(3, off, n, 0)
			if rnd.Intn(3) == 0 {
				event(4, off, n/3, 0)
			}
			event(2, off, n/2, 0)
		}
		event(2, start, end-start, 0)
		if b.size() != 0 || b.hasPendingRetransmission() || b.streamBytesOutstanding != 0 {
			t.Fatal("unreleased send buffer")
		}
	}
	rc.run(t, "5e641ba21abe73cc75649593fbd94ed8f7ee9dfd7589182d1f52d43c95e98051")
}

func TestStreamSendBufferInlining(t *testing.T) {
	var b streamSendBufferInlining
	short := bytes.Repeat([]byte{'s'}, sendBufferMaxInlinedSize)
	long := bytes.Repeat([]byte{'l'}, sendBufferMaxInlinedSize+1)
	b.saveStreamData(short)
	b.saveStreamData(long)
	short[0], long[0] = 0, 0
	if b.intervalDeque.container.At(0).slice.external != nil || b.intervalDeque.container.At(0).slice.lastByte() != 15 || b.intervalDeque.container.At(1).slice.isInlined() {
		t.Fatal("short and long slice storage")
	}
	tail := bytes.Repeat([]byte{'t'}, streamSendBufferSliceSize+3)
	b.saveStreamData(tail)
	if b.size() != 4 || b.intervalDeque.container.At(3).slice.lastByte() != 3 {
		t.Fatal("missing inline tail")
	}
	if view, ok := readSendBuffer(&b, 0, 15); !ok || view[0] != 's' || cap(view) != 15 {
		t.Fatal("short write")
	}
	if !b.intervalDeque.cacheValid || b.intervalDeque.cachedIndex != 1 {
		t.Fatal("iterator did not advance")
	}
	if view, ok := readSendBuffer(&b, 15, 3); !ok || string(view) != "lll" || cap(view) != 3 {
		t.Fatal("long write")
	}
	if b.intervalDeque.dataAt(0).index != 0 || b.intervalDeque.cachedIndex != 2 {
		t.Fatal("backward lookup moved the cache")
	}
	if got, ok := readSendBuffer(&b, 14, 18); !ok || string(got) != "sllllllllllllllllt" {
		t.Fatalf("cross-slice read %q", got)
	}
	if _, ok := readSendBuffer(&b, b.streamOffset-1, 2); ok {
		t.Fatal("read past the send buffer")
	}
	if _, ok := readSendBuffer(&b, b.streamOffset-1, 1); !ok || b.intervalDeque.cacheValid {
		t.Fatal("past-the-end iterator did not clear cache")
	}
}

func TestStreamSendBufferOutOfOrderAck(t *testing.T) {
	var b streamSendBufferInlining
	long := bytes.Repeat([]byte{'b'}, 16)
	if n := b.saveMemSliceSpan([][]byte{[]byte("aa"), nil, long, []byte("cc")}); n != 20 || &long[0] != &b.intervalDeque.container.At(1).slice.view()[0] {
		t.Fatal("unexpected span length or copy")
	}
	b.onStreamDataConsumed(20)
	b.onStreamDataLost(0, 20)
	if n, ok := b.onStreamDataAcked(2, 16); !ok || n != 16 || !b.intervalDeque.container.At(1).slice.empty() || b.intervalDeque.container.At(1).slice.external != nil || b.size() != 3 {
		t.Fatal("middle slice was not released in place")
	}
	if _, ok := readSendBuffer(&b, 1, 3); ok {
		t.Fatal("read across acked hole")
	}
	b.onStreamDataLost(0, 20)
	if next := b.nextPendingRetransmission(); next.offset != 0 || next.length != 2 {
		t.Fatal(next)
	}
	b.onStreamDataRetransmitted(0, 2)
	if next := b.nextPendingRetransmission(); next.offset != 18 || next.length != 2 {
		t.Fatal(next)
	}
	if n, ok := b.onStreamDataAcked(0, 18); !ok || n != 2 || b.size() != 1 || b.intervalDeque.dataAt(18).index != 0 {
		t.Fatal("partially overlapping ack")
	}
	if n, ok := b.onStreamDataAcked(16, 5); ok || n != 3 || b.streamBytesOutstanding != 2 {
		t.Fatal("over-ack changed outstanding byte count")
	}
	if n, ok := b.onStreamDataAcked(18, 2); !ok || n != 2 || !b.intervalDeque.empty() || b.hasPendingRetransmission() {
		t.Fatal("final ack")
	}
}

func TestSequencerScatterGatherWrap(t *testing.T) {
	const capacity = 8*blockSizeBytes + 7
	const start = blockSizeBytes - 5
	b := newStreamSequencerBuffer(capacity)
	if n, code, details := b.onStreamData(0, make([]byte, start)); code != qNoError || n != start || !b.markConsumed(n) {
		t.Fatal(n, code, details)
	}
	input := make([]byte, capacity)
	rand.New(rand.NewSource(900)).Read(input)
	if n, code, details := b.onStreamData(start, input); code != qNoError || n != capacity {
		t.Fatal(n, code, details)
	}
	var iov [10][]byte
	if n := b.getReadableRegions(iov[:2]); n != 2 || len(iov[0]) != 5 || len(iov[1]) != blockSizeBytes {
		t.Fatal("limited iovec")
	}
	if n := b.getReadableRegions(iov[:]); n != 10 || len(iov[8]) != 7 || len(iov[9]) != start {
		t.Fatal("wrapped iovec")
	}
	for i, v := range iov {
		if len(v) != cap(v) || i != 0 && &v[0] != &b.blocks[i%9][0] {
			t.Fatal("unexpected view", i)
		}
	}
	if &iov[0][0] != &b.blocks[0][start] || !bytes.Equal(bytes.Join(iov[:], nil), input) {
		t.Fatal("invalid regions")
	}
	output := make([]byte, capacity)
	n, code, details := b.readv(output[:3], nil, output[3:10], output[10:capacity-1])
	if code != qNoError || n != capacity-1 || b.blocks[0] == nil || b.blocks[8] != nil {
		t.Fatal("premature block retirement", n, code, details)
	}
	if n, code, details := b.readv(output[capacity-1:]); code != qNoError || n != 1 || b.blocks[0] != nil || !bytes.Equal(output, input) {
		t.Fatal("final block", n, code, details)
	}
	if n := b.getReadableRegions(iov[:]); n != 0 || iov[0] != nil {
		t.Fatal("empty regions")
	}
}

type sequencerObserver struct {
	code          QuicErrorCode
	details       string
	id            uint32
	notifications int
	consumed      uint64
	finAt         uint64
	reset         ResetStreamError
}

func (o *sequencerObserver) ID() uint32       { return o.id }
func (o *sequencerObserver) OnDataAvailable() { o.notifications++ }
func (o *sequencerObserver) onUnrecoverableError(code QuicErrorCode, details string) {
	o.code, o.details = code, details
}
func (o *sequencerObserver) onFinRead()                           { o.finAt = o.consumed }
func (o *sequencerObserver) addBytesConsumed(n uint64)            { o.consumed += n }
func (o *sequencerObserver) ResetWithError(code ResetStreamError) { o.reset = code }

func TestStreamSequencerEvents(t *testing.T) {
	for _, level := range []bool{false, true} {
		stream := &sequencerObserver{id: 4}
		s := newStreamSequencer(stream)
		s.levelTriggered = level
		frame := func(offset uint64, data string, fin, notify bool) {
			t.Helper()
			before := stream.notifications
			s.onStreamFrame(NewStreamFrame(4, fin, offset, []byte(data)))
			if stream.code != qNoError || stream.notifications-before != int(bit(notify)) {
				t.Fatal(level, offset, stream.notifications-before, stream.details)
			}
		}
		frame(5, "f", false, false)
		frame(0, "a", false, true)
		frame(0, "a", false, false)
		frame(1, "bcde", false, level)
		frame(6, "", false, false)
		s.MarkConsumed(6)
		if s.numFramesReceived != 5 || s.numDuplicateFramesReceived != 1 || stream.consumed != 6 {
			t.Fatal("incorrect duplicate accounting")
		}
		frame(6, "", true, true)
		if !s.isClosed() || !s.isAllDataAvailable() {
			t.Fatal("standalone FIN")
		}
	}
	stream := &sequencerObserver{id: maxQuicStreamID}
	s := newStreamSequencer(stream)
	s.onCryptoFrame(cryptoFrame{offset: 3, dataBuffer: []byte("d"), dataLength: 1})
	if stream.notifications != 0 || stream.code != qNoError {
		t.Fatal(stream.notifications, stream.details)
	}
	s.onCryptoFrame(cryptoFrame{dataBuffer: []byte("abc"), dataLength: 3})
	if stream.notifications != 1 || stream.code != qNoError {
		t.Fatal(stream.notifications, stream.details)
	}
	s.onCryptoFrame(cryptoFrame{offset: 4, dataBuffer: []byte("e"), dataLength: 1})
	if stream.notifications != 1 || stream.code != qNoError {
		t.Fatal(stream.notifications, stream.details)
	}
	if view := s.GetReadableRegion(); string(view) != "abcde" {
		t.Fatal(string(view))
	}
}

func TestSequencerStopReadingCreditsBeforeFin(t *testing.T) {
	stream := &sequencerObserver{id: 5}
	s := newStreamSequencer(stream)
	s.setBlockedUntilFlush()
	s.onStreamFrame(NewStreamFrame(5, true, 0, []byte("abc")))
	if stream.notifications != 0 || stream.code != qNoError {
		t.Fatal("unexpected notification while blocked", stream)
	}
	s.setUnblocked()
	if stream.code != qNoError || stream.notifications != 1 {
		t.Fatal(stream)
	}
	s.stopReading()
	s.stopReading()
	if stream.consumed != 3 || stream.finAt != 3 || stream.notifications != 1 {
		t.Fatal(stream)
	}
}

func TestStreamSequencerErrors(t *testing.T) {
	stream := &sequencerObserver{id: 5}
	s := newStreamSequencer(stream)
	s.MarkConsumed(1)
	if stream.reset != resetErrorFromInternal(rErrorProcessingStream) || stream.consumed != 0 {
		t.Fatal(stream)
	}
	s.onReliableReset(9)
	s.onStreamFrame(NewStreamFrame(5, true, 8, nil))
	if stream.code != qStreamMultipleOffset {
		t.Fatal(stream)
	}
	stream = &sequencerObserver{id: 5}
	s = newStreamSequencer(stream)
	s.onStreamFrame(NewStreamFrame(5, false, 0, []byte("ab")))
	if stream.code != qNoError {
		t.Fatal(stream)
	}
	s.bufferedFrames.blocks[0] = nil
	n := s.readv(make([]byte, 2))
	if n != 0 || stream.code != qStreamSequencerInvalidState ||
		stream.details != "Stream 5: QuicStreamSequencerBuffer error: Readv() dest == nullptr: 0 blocks_[0] == nullptr: 1 Received frames: { [0, 2) } total_bytes_read_ = 0" {
		t.Fatal(n, stream)
	}
	stream = &sequencerObserver{id: maxQuicStreamID}
	crypto := newStreamSequencer(stream)
	crypto.onCryptoFrame(cryptoFrame{offset: streamReceiveWindowLimit, dataBuffer: []byte("x"), dataLength: 1})
	if stream.code != qInternalError || stream.details != "Stream 4294967295: QUIC_INTERNAL_ERROR: Received data beyond available range." {
		t.Fatal(stream)
	}
}

func TestStreamIDBoundaries(t *testing.T) {
	var s Session
	if isClientInitiatedStreamID(getInvalidStreamID()) || isServerInitiatedStreamID(getInvalidStreamID()) || s.isIncomingStream(getInvalidStreamID()) {
		t.Fatal("invalid stream ID is not initiated by either endpoint")
	}
	for id, want := range []streamType{bidirectional, bidirectional, writeUnidirectional, readUnidirectional} {
		for _, n := range []uint32{uint32(id), maxQuicStreamID - 7 + uint32(id)} {
			if getStreamType(n, s.isIncomingStream(n)) != want || isClientInitiatedStreamID(n) != (id%2 == 0) {
				t.Fatalf("stream %d: unexpected direction", n)
			}
		}
	}
	m := newStreamIDManager(nil, false, 0, 0)
	if !m.maybeAllowNewOutgoingStreams(maxQuicStreamCount) || m.outgoingMaxStreams != getMaxStreamCount() {
		t.Fatal("max stream count")
	}
	m.nextOutgoingStreamID = maxQuicStreamID - 3
	m.outgoingStreamCount = getMaxStreamCount() - 1
	if !m.canOpenNextOutgoingStream() || m.getNextOutgoingStreamID() != maxQuicStreamID-3 || m.canOpenNextOutgoingStream() || m.nextOutgoingStreamID != 0 {
		t.Fatal("32-bit outgoing stream ID boundary")
	}
}

func TestStreamIDs(t *testing.T) {
	var rc referenceCases
	session := &Session{}
	session.isConfigured = true
	session.controlFrameManager = newControlFrameManager(session)
	control := &session.controlFrameManager
	m := newStreamIDManager(session, true, 23, 103)
	event := func(method int, n uint32) {
		var v uint64
		detail := ""
		switch method {
		case 0:
			var ok bool
			ok, detail = m.maybeIncreaseLargestPeerStreamID(n)
			v = uint64(bit(ok))
		case 1:
			m.onStreamClosed(n)
		case 2:
			v = uint64(bit(m.isAvailableStream(n)))
		case 3:
			v = uint64(bit(m.maybeAllowNewOutgoingStreams(n)))
		case 4:
			if m.canOpenNextOutgoingStream() {
				v = uint64(m.getNextOutgoingStreamID())
			}
		}
		rc.check(fmt.Sprint("I ", method, " ", n), v, m.outgoingMaxStreams, m.outgoingStreamCount, m.incomingActualMaxStreams, m.incomingAdvertisedMaxStreams, m.incomingStreamCount, len(m.availableStreams), detail)
		for control.willingToWrite() {
			f, _ := control.nextFrame()
			control.onControlFrameSent(f)
			control.onControlFrameAcked(f)
		}
	}
	rnd := rand.New(rand.NewSource(549))
	for i := 0; i < 50; i++ {
		for _, v := range rnd.Perm(21) {
			id := uint32((i*21+v)*4 + 3)
			event(2, id)
			event(0, id)
			event(2, id)
			event(1, id)
			event(4, 0)
		}
		event(3, uint32(i*20+10))
		event(0, uint32(i*21*4+9999))
	}
	rc.run(t, "4bd39aa8f04fb4f1d16632c28681f6aaced360374488bdab0c5a03832dd8e069")
}

func TestPendingStreamConsumesOnlyReadableBytes(t *testing.T) {
	s := activeTestSession(t)
	st := newPendingStream(3, s)
	st.onStreamFrame(streamFrame{streamID: 3, dataBuffer: []byte{0x40}, dataLength: 1})
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	st.sequencer.MarkConsumed(2)
	if st.sequencer.numBytesConsumed() != 0 || st.flowController.bytesConsumed != 0 || s.flowController.bytesConsumed != 0 {
		t.Fatal("credited bytes past a partial stream type")
	}
	st.sequencer.MarkConsumed(1)
	if st.sequencer.numBytesConsumed() != 1 || st.flowController.bytesConsumed != 1 || s.flowController.bytesConsumed != 1 {
		t.Fatal("missing flow-control credit")
	}
}
