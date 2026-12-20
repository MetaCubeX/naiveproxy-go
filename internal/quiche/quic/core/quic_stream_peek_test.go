package core

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

// The raw-stream tests use the same wait protocol as Read while
// observing the decoder cursor independently from MarkConsumed.
func (st *Stream) peekOrWait(offset uint64) ([]byte, <-chan struct{}, error) {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := st.peekRegion(offset)
	if len(data) > 0 || err != nil {
		return data, nil, err
	}
	return nil, waitChannel(&st.readReady), nil
}

// Read the peer's entire message through the HTTP/3 view API. Keep
// the receive window unchanged until the test calls MarkConsumed.
func peekTestMessage(t *testing.T, st *Stream, n int) []byte {
	t.Helper()
	var got []byte
	for {
		data, ready, err := st.peekOrWait(uint64(len(got)))
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, data...)
		if len(got) > n {
			t.Fatal("too much data", len(got))
		}
		s := st.session
		s.mu.Lock()
		end, deadline := st.sequencer.closeOffset, st.readDeadline
		s.mu.Unlock()
		if uint64(len(got)) == end {
			if len(got) != n {
				t.Fatal("unexpected final offset", len(got))
			}
			return got
		}
		if len(data) == 0 {
			waitForStream(ready, s.done, deadline)
		}
	}
}

func TestProxyHandleCleanFin(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	st.finBuffered, st.finReceived = true, true
	if st.HasCleanFin() {
		t.Fatal("buffering FIN does not count as sending it")
	}
	st.finSent, st.finReceived = true, false
	if st.HasCleanFin() {
		t.Fatal("missing peer FIN")
	}
	st.finReceived = true
	if !st.HasCleanFin() {
		t.Fatal("both directions finished without an error")
	}
	st.streamError = resetErrorFromInternal(rStreamCancelled)
	if st.HasCleanFin() {
		t.Fatal("stream error after FIN")
	}
	st.streamError = noResetError()
	st.connectionError = qInternalError
	if st.HasCleanFin() {
		t.Fatal("connection error after FIN")
	}
}

func TestStreamPeekAndMarkConsumed(t *testing.T) {
	s := activeTestSession(t)
	s.onMaxStreamsFrame(quicFrame{typ: fMaxStreamsBidirectional, streamCount: 1})
	st, err := s.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	const window = 4 * blockSizeBytes
	for _, c := range []*flowController{&st.flowController, &s.flowController} {
		c.receiveWindowOffset = window
		c.receiveWindowSize = window
	}
	before := s.controlFrameManager.controlFrames.Size()
	// A later fragment and FIN arrive first. The first missing byte
	// prevents the decoder from reading past this gap.
	payload := bytes.Repeat([]byte("0123456789abcdef"), window/16)
	if err = st.onStreamFrame(quicFrame{typ: fStream, offset: 1, dataLength: uint16(len(payload[1:])), data: payload[1:], fin: true}); err != nil {
		t.Fatal(err)
	}
	data, ready, err := st.peekOrWait(0)
	if len(data) != 0 || ready == nil || err != nil {
		t.Fatalf("gap %v %v %v", data, ready, err)
	}
	if err = st.onStreamFrame(quicFrame{typ: fStream, dataLength: uint16(len(payload[:1])), data: payload[:1]}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ready:
	default:
		t.Fatal("no wakeup at gap fill")
	}
	b := &st.sequencer.bufferedFrames
	for i := 0; i < 4; i++ {
		off := i * blockSizeBytes
		view, ch, err := st.peekOrWait(uint64(off))
		if err != nil || ch != nil || len(view) != blockSizeBytes || cap(view) != len(view) || &view[0] != &b.blocks[i][0] || !bytes.Equal(view, payload[off:off+blockSizeBytes]) {
			t.Fatalf("region %d length %d wait %v err %v", i, len(view), ch, err)
		}
	}
	if b.totalBytesRead != 0 || b.numBytesBuffered != window || st.pendingConsumed != window || st.flowController.bytesConsumed != 0 || s.flowController.bytesConsumed != 0 || s.controlFrameManager.controlFrames.Size() != before {
		t.Fatal("peek consumed, credited, or copied the unread body")
	}
	// Resume part way through the first decoded block, as after a QPACK wait.
	st.MarkConsumed(13)
	view, _, err := st.peekOrWait(13)
	if err != nil || !bytes.Equal(view, payload[13:blockSizeBytes]) || st.pendingConsumed != window-13 {
		t.Fatalf("resumed region %d: %v", len(view), err)
	}
	if stale, _, err := st.peekOrWait(12); err == nil || len(stale) != 0 {
		t.Fatal("peek returned a consumed byte")
	}
	data, ready, err = st.peekOrWait(window)
	if len(data) != 0 || ready == nil || err != nil {
		t.Fatalf("early FIN %d: %v", len(data), err)
	}
	st.MarkConsumed(window/2 - 13)
	if s.controlFrameManager.controlFrames.Size() != before || st.flowController.bytesConsumed != window/2 || s.flowController.bytesConsumed != window/2 || b.blocks[0] != nil || b.blocks[1] != nil || b.blocks[2] == nil {
		t.Fatal("incorrect half-window accounting")
	}
	st.MarkConsumed(1)
	frames := s.controlFrameManager.testFrames()[before:]
	if len(frames) != 2 || frames[0].typ != fMaxStreamData || frames[1].typ != fMaxData || frames[0].offset != window+window/2+1 || frames[1].offset != frames[0].offset {
		t.Fatalf("receive credit %+v", frames)
	}
	select {
	case <-ready:
		t.Fatal("EOF before body consumption")
	default:
	}
	st.MarkConsumed(window/2 - 1)
	select {
	case <-ready:
	default:
		t.Fatal("missing EOF wakeup")
	}
	if _, _, err = st.peekOrWait(window); err != io.EOF || st.flowController.bytesConsumed != window || s.flowController.bytesConsumed != window || b.blocks != nil || st.pendingConsumed != 0 {
		t.Fatalf("final drain: %v", err)
	}
}

func TestStreamResetAfterPeek(t *testing.T) {
	s := activeTestSession(t)
	s.onMaxStreamsFrame(quicFrame{typ: fMaxStreamsBidirectional, streamCount: 1})
	st, err := s.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	const offset = blockSizeBytes
	if err = st.onStreamFrame(quicFrame{typ: fStream, dataLength: uint16(offset), data: make([]byte, offset)}); err != nil {
		t.Fatal(err)
	}
	if p, _, err := st.peekOrWait(0); err != nil || len(p) != offset {
		t.Fatal(len(p), err)
	}
	_, ready, err := st.peekOrWait(offset)
	if ready == nil || err != nil {
		t.Fatal("missing read wait", err)
	}
	reset := st.ReadReset()
	if err = st.onStreamReset(quicFrame{typ: fRSTStream, offset: offset, value: 0x10c}); err != nil {
		t.Fatal(err)
	}
	for _, ch := range []<-chan struct{}{ready, reset} {
		select {
		case <-ch:
		default:
			t.Fatal("reset failed to wake decoder")
		}
	}
	// The application may have been returning data concurrently with a
	// reset. This delayed acknowledgement must not credit discarded bytes.
	st.MarkConsumed(offset)
	var se *StreamError
	if p, _, err := st.peekOrWait(0); !errors.As(err, &se) || !se.Remote || se.Code != 0x10c || len(p) != 0 {
		t.Fatalf("region after reset %d %v", len(p), err)
	}
	if st.pendingConsumed != 0 || st.sequencer.bufferedFrames.blocks != nil || st.flowController.bytesConsumed != 0 || s.flowController.bytesConsumed != 0 {
		t.Fatal("retained data or credited reset twice")
	}
	st.CancelWrite(0x10c)
	if s.flowController.bytesConsumed != offset || s.err != nil {
		t.Fatal(s.flowController.bytesConsumed, s.err)
	}
}

func TestGetReadableRegionAfterStreamType(t *testing.T) {
	s := activeTestSession(t)
	v := &pendingStreamVisitor{}
	s.application = v
	onStreamFrame := func(offset uint64, data []byte) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.onStreamFrame(quicFrame{typ: fStream, id: 3, offset: offset, dataLength: uint16(len(data)), data: data}, s.start)
	}

	payload := make([]byte, blockSizeBytes+33)
	payload[0] = 0x80
	for i := 4; i < len(payload); i++ {
		payload[i] = byte(i)
	}
	if err := onStreamFrame(1, payload[1:]); err != nil {
		t.Fatal(err)
	}
	if !s.pendingStreamMap.contains(3) || v.stream != nil || v.calls != 0 {
		t.Fatal("unfilled gap")
	}
	if err := onStreamFrame(0, payload[:1]); err != nil {
		t.Fatal(err)
	}
	st := v.stream
	if st == nil || v.streamType != 0 || v.calls != 1 {
		t.Fatal("gap fill did not wake control stream", v.streamType, v.calls)
	}

	if !st.sequencer.levelTriggered {
		t.Fatal("control stream must be notified whenever readable data grows")
	}
	for _, span := range []struct{ off, end, consume int }{
		{4, blockSizeBytes, 7}, {11, blockSizeBytes, blockSizeBytes - 11}, {blockSizeBytes, len(payload), 33},
	} {
		data := st.GetReadableRegion()
		if len(data) != cap(data) || !bytes.Equal(data, payload[span.off:span.end]) {
			t.Fatalf("region %d: %d", span.off, len(data))
		}
		if st.flowController.bytesConsumed != uint64(span.off) || s.flowController.bytesConsumed != st.flowController.bytesConsumed {
			t.Fatal("credited undecoded prefix", span.off)
		}
		st.MarkConsumed(uint64(span.consume))
	}
	if data := st.GetReadableRegion(); len(data) != 0 {
		t.Fatal("unexpected decoder input")
	}
	if st.pendingConsumed != 0 || st.flowController.bytesConsumed != uint64(len(payload)) {
		t.Fatal("bad final accounting")
	}
	if err := onStreamFrame(uint64(len(payload)), []byte{1}); err != nil || v.calls != 2 {
		t.Fatal("missing decoder callback", v.calls, err)
	}
}

func TestInvalidMarkConsumedResetsOnlyStream(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	if err := st.onStreamFrame(quicFrame{typ: fStream, dataLength: 4, data: []byte("data")}); err != nil {
		t.Fatal(err)
	}
	if len(st.GetReadableRegion()) != 4 {
		t.Fatal("missing region")
	}
	st.MarkConsumed(5)
	if s.err != nil || !st.rstSent || s.controlFrameManager.controlFrames.Size() != 2 || s.controlFrameManager.controlFrames.At(1).value != rstStreamErrorCodeToIETFResetStreamErrorCode(rErrorProcessingStream) {
		t.Fatal("invalid consumption should only reset this stream", s.err, s.controlFrameManager.controlFrames)
	}
}

func TestDetachHandleKeepsTransport(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	st.AttachProxyHandle(nil)
	if err := st.WriteOrBufferData([]byte("before"), false); err != nil {
		t.Fatal(err)
	}
	_, wait, err := st.peekOrWait(0)
	if err != nil || wait == nil {
		t.Fatal("read wait", err)
	}
	done := st.testWriteNotification()
	reset := st.ReadReset()
	detached := errors.New("request can be retried")
	st.DetachHandle(detached)
	st.Reset(0x10c) // Disconnect must ignore the handle detached by GOAWAY.
	for _, ch := range []<-chan struct{}{wait, done} {
		select {
		case <-ch:
		default:
			t.Fatal("waiter not notified")
		}
	}
	select {
	case <-reset:
		t.Fatal("GOAWAY signalled RESET")
	default:
	}
	if err := st.WaitForWriteDrain(); err != detached {
		t.Fatal("write wait", err)
	}
	if _, _, err := st.peekOrWait(0); err != detached {
		t.Fatal("read", err)
	}
	if _, err := st.WriteOrBufferBody([]byte{0, 3}, []byte("new"), false); err != detached {
		t.Fatal("new write", err)
	}
	if st.rstSent || st.stopSendingSent || s.controlFrameManager.controlFrames.Size() != 0 {
		t.Fatal("GOAWAY reset transport")
	}
	f := s.scopedPacketFlusher(make([]byte, maxOutgoingPacketSize), s.start)
	defer f.clear()
	s.onCanWrite(&f)
	if len(f.current.frames) != 1 || writtenStreamData(t, s, f.current.frames[0]) != "before" || !st.isWaitingForAcks() {
		t.Fatal("buffered data discarded")
	}
	st.onStreamFrameAcked(0, 6, false, 0, time.Time{}, new(uint64), false)
	if st.isWaitingForAcks() || s.err != nil {
		t.Fatal("transport lost acknowledgement", s.err)
	}
}

func TestProxyHandleEOFLifecycle(t *testing.T) {
	for _, tt := range []struct {
		name, payload       string
		ackFirst, peerReset bool
	}{
		{"empty", "", true, false},
		{"body", "response", true, false},
		{"before_ack", "response", false, false},
		{"peer_reset", "response", true, true},
		{"peer_reset_before_ack", "", false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := activeTestSession(t)
			st := s.createStream(0)
			st.AttachProxyHandle(nil)
			if err := st.WriteOrBufferData([]byte("request"), true); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, maxOutgoingPacketSize)
			if wire, err := s.quicConnection.onCanWrite(buf, s.start); err != nil || len(wire) == 0 || !st.finSent {
				t.Fatal("missing local FIN", err)
			}
			ack := func() {
				t.Helper()
				if err := s.onAckFrame(application, 1, &ackFrame{largestAcked: 1, packets: packetNumberQueue{{1, 2}}}, s.start, s.start); err != nil {
					t.Fatal(err)
				}
			}
			if tt.ackFirst {
				ack()
			}
			_, ready, err := st.peekOrWait(0)
			if err != nil || ready == nil {
				t.Fatal("missing wait", err)
			}
			reset := st.ReadReset()
			if err := st.onStreamFrame(quicFrame{typ: fStream, dataLength: uint16(len(tt.payload)), data: []byte(tt.payload), fin: true}); err != nil {
				t.Fatal(err)
			}
			select {
			case <-ready:
			default:
				t.Fatal("missing FIN wakeup")
			}
			end := uint64(len(tt.payload))
			if end != 0 {
				data, _, err := st.peekOrWait(0)
				if err != nil || string(data) != tt.payload {
					t.Fatal("body", err)
				}
				_, wait, err := st.peekOrWait(end)
				if err != nil || wait == nil {
					t.Fatal("unexpected early EOF", err)
				}
				st.MarkConsumed(end - 1)
				select {
				case <-wait:
					t.Fatal("early EOF wakeup")
				default:
				}
				st.MarkConsumed(1)
				select {
				case <-wait:
				default:
					t.Fatal("missing final-consumption wakeup")
				}
			}
			for i := 0; i < 2; i++ {
				if data, wait, err := st.peekOrWait(end); len(data) != 0 || wait != nil || err != io.EOF {
					t.Fatalf("EOF %d: %v", i, err)
				}
			}
			if st.readSideClosed || st.isZombie() || s.streamMap[st.id] != st || s.flowController.bytesConsumed != end || st.flowController.bytesConsumed != end {
				t.Fatal("drained proxy handle did not survive EOF")
			}
			if s.numOutgoingDrainingStreams != 1 || !s.shouldKeepConnectionAlive() {
				t.Fatal("drained proxy handle lost keep-alive at EOF")
			}
			for _, block := range st.sequencer.bufferedFrames.blocks {
				if block != nil {
					t.Fatal("retained consumed data")
				}
			}
			select {
			case <-reset:
				t.Fatal("EOF generated RESET_STREAM")
			default:
			}
			if tt.peerReset {
				if err := s.processFrame(application, quicFrame{typ: fRSTStream, id: st.id, offset: end, value: 0x10d}, s.start); err != nil {
					t.Fatal(err)
				}
				select {
				case <-reset:
				default:
					t.Fatal("peer reset after EOF missed")
				}
				st.Reset(0x10c)
				if !tt.ackFirst {
					ack()
				}
				if s.controlFrameManager.controlFrames.Size() != 0 || len(s.streamMap) != 0 || s.shouldKeepConnectionAlive() {
					t.Fatal("reset on detached stream")
				}
				return
			}
			st.Reset(0x10c)
			st.Reset(0x10c)
			if !tt.ackFirst {
				ack()
			}
			frames := s.controlFrameManager.testFrames()
			if s.shouldKeepConnectionAlive() {
				t.Fatal("detached proxy handle kept the session alive")
			}
			if len(s.streamMap) != 0 || len(frames) != 2 || frames[0].typ != fStopSending || frames[1].typ != fRSTStream || frames[1].offset != 7 || frames[0].value != 0x10c || frames[1].value != 0x10c {
				t.Fatalf("disconnect after EOF: %+v", frames)
			}
		})
	}
}

func TestProxyHandleRequiresBidirectionalRequest(t *testing.T) {
	s := activeTestSession(t)
	for _, id := range []uint32{2, 3, 6, 7, 10, 11} {
		st := s.createStream(id)
		st.AttachProxyHandle(nil)
		if st.proxyHandle {
			t.Fatal("unidirectional stream attached to proxy", id)
		}
	}
}

func TestProxyEOFOnConnectionClosed(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	st.AttachProxyHandle(nil)
	if err := st.onStreamFrame(quicFrame{typ: fStream, fin: true}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.peekOrWait(0); err != io.EOF || st.readSideClosed {
		t.Fatal("lost handle at EOF", err)
	}
	s.fail(newConnectionCloseFrame(qNoError, 0, "session closed", 0), false)
	st.onConnectionClosed()
	if _, _, err := st.peekOrWait(0); err != io.EOF || !st.readSideClosed {
		t.Fatal("lost a previously delivered EOF", err)
	}
	if err := st.WaitForWriteDrain(); err != s.Err() {
		t.Fatal("missing connection error on open write side", err)
	}
	select {
	case <-st.ReadReset():
		t.Fatal("closed connection became a stream reset")
	default:
	}
}

func TestProxyHandleResetThenStopSending(t *testing.T) {
	for _, late := range []bool{false, true} {
		s := activeTestSession(t)
		st := s.createStream(0)
		var callbacks int
		var closed bool
		cb := func() error {
			callbacks++
			closed = st.WriteSideClosed() && st.WriteErr() != nil
			return nil
		}
		if !late && st.AttachProxyHandle(cb) {
			t.Fatal("unexpected buffered response")
		}
		s.mu.Lock()
		err := s.onRSTStream(quicFrame{typ: fRSTStream, id: st.id, resetCode: rStreamCancelled, value: 0x10c}, s.start)
		s.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if late {
			if !st.AttachProxyHandle(cb) {
				t.Fatal("missed early reset")
			}
			_ = cb() // Process the already buffered event.
		}
		if callbacks != 1 || closed || st.writeSideClosed || !st.readSideClosed || st.rstSent || st.stopSendingSent {
			t.Fatal("RESET_STREAM must only close the read side", callbacks, closed)
		}
		s.mu.Lock()
		err = s.onStopSendingFrame(quicFrame{typ: fStopSending, id: st.id, resetCode: rStreamCancelled, value: 0x10c})
		s.mu.Unlock()
		if err != nil || callbacks != 2 || !closed || !st.writeSideClosed || !st.rstSent || st.stopSendingSent {
			t.Fatal("STOP_SENDING must complete the close callback", err, callbacks, closed)
		}
	}
}
