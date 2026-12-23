package core

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
)

// Keep the receive window unchanged until the test calls MarkConsumed.
func peekTestMessage(t *testing.T, st *Stream, n int) []byte {
	t.Helper()
	var got []byte
	for len(got) < n {
		var data []byte
		var err error
		st.session.onTestSequence(func() { data, err = st.peekTestRegion(uint64(len(got))) })
		if err != nil || len(data) == 0 {
			t.Fatalf("peek at offset %d: %v", len(got), err)
		}
		got = append(got, data...)
	}
	return got
}

func TestStreamPeekAndMarkConsumed(t *testing.T) {
	s := activeTestSession(t)
	s.onMaxStreamsFrame(maxStreamsFrame{streamCount: 1})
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
	st.OnStreamFrame(streamFrame{offset: 1, dataLength: uint16(len(payload[1:])), dataBuffer: payload[1:], fin: true})
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	data, err := st.peekTestRegion(0)
	if len(data) != 0 || err != nil {
		t.Fatalf("gap %v %v", data, err)
	}
	st.OnStreamFrame(streamFrame{dataLength: uint16(len(payload[:1])), dataBuffer: payload[:1]})
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	b := &st.sequencer.bufferedFrames
	// QUICHE can peek at any received offset without peeking at the prefix.
	if tail := st.sequencer.peekRegion(window - 3); !bytes.Equal(tail, payload[window-3:]) {
		t.Fatal("missing later region")
	}
	for i := 0; i < 4; i++ {
		off := i * blockSizeBytes
		view, err := st.peekTestRegion(uint64(off))
		if err != nil || len(view) != blockSizeBytes || cap(view) != len(view) || &view[0] != &b.blocks[i][0] || !bytes.Equal(view, payload[off:off+blockSizeBytes]) {
			t.Fatalf("region %d length %d err %v", i, len(view), err)
		}
	}
	if b.totalBytesRead != 0 || b.numBytesBuffered != window || b.readableBytes() != window || st.flowController.bytesConsumed != 0 || s.flowController.bytesConsumed != 0 || s.controlFrameManager.controlFrames.Size() != before {
		t.Fatal("peek consumed, credited, or copied the unread body")
	}
	// Resume part way through the first decoded block, as after a QPACK wait.
	st.sequencer.MarkConsumed(13)
	view, err := st.peekTestRegion(13)
	if err != nil || !bytes.Equal(view, payload[13:blockSizeBytes]) || b.readableBytes() != window-13 {
		t.Fatalf("resumed region %d: %v", len(view), err)
	}
	if stale := st.sequencer.peekRegion(12); len(stale) != 0 {
		t.Fatal("peek returned a consumed byte")
	}
	data, err = st.peekTestRegion(window)
	if len(data) != 0 || err != nil {
		t.Fatalf("early FIN %d: %v", len(data), err)
	}
	st.sequencer.MarkConsumed(window/2 - 13)
	if s.controlFrameManager.controlFrames.Size() != before || st.flowController.bytesConsumed != window/2 || s.flowController.bytesConsumed != window/2 || b.blocks[0] != nil || b.blocks[1] != nil || b.blocks[2] == nil {
		t.Fatal("incorrect half-window accounting")
	}
	st.sequencer.MarkConsumed(1)
	frames := s.controlFrameManager.testFrames()[before:]
	if len(frames) != 2 ||
		frames[0].typ != frameWindowUpdate || frames[0].windowUpdateFrame.streamID == getInvalidStreamID() ||
		frames[1].typ != frameWindowUpdate || frames[1].windowUpdateFrame.streamID != getInvalidStreamID() ||
		frames[0].windowUpdateFrame.maxData != window+window/2+1 ||
		frames[1].windowUpdateFrame.maxData != frames[0].windowUpdateFrame.maxData {
		t.Fatalf("receive credit %+v", frames)
	}
	if st.sequencer.isClosed() {
		t.Fatal("EOF before body consumption")
	}
	st.sequencer.MarkConsumed(window/2 - 1)
	if _, err = st.peekTestRegion(window); err != io.EOF || st.flowController.bytesConsumed != window || s.flowController.bytesConsumed != window || b.blocks != nil {
		t.Fatalf("final drain: %v", err)
	}
}

func TestStreamResetAfterPeek(t *testing.T) {
	s := activeTestSession(t)
	s.onMaxStreamsFrame(maxStreamsFrame{streamCount: 1})
	st, err := s.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	const offset = blockSizeBytes
	st.OnStreamFrame(streamFrame{dataLength: uint16(offset), dataBuffer: make([]byte, offset)})
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	if p, err := st.peekTestRegion(0); err != nil || len(p) != offset {
		t.Fatal(len(p), err)
	}
	if data, err := st.peekTestRegion(offset); len(data) != 0 || err != nil {
		t.Fatal("unexpected read", data, err)
	}
	st.onStreamReset(rstStreamFrame{byteOffset: offset, ietfErrorCode: 0x10c})
	if err := st.session.err; err != nil || !(st.rstReceived || st.stopSendingSent) {
		t.Fatal("missing stream reset", err)
	}
	// A reset releases the borrowed view. The closed read side can no
	// longer return these bytes for a second flow-control credit.
	var se *StreamError
	if p, err := st.peekTestRegion(0); !errors.As(err, &se) || !se.Remote || se.Code != 0x10c || len(p) != 0 {
		t.Fatalf("region after reset %d %v", len(p), err)
	}
	if st.sequencer.bufferedFrames.blocks != nil || st.flowController.bytesConsumed != 0 || s.flowController.bytesConsumed != 0 {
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
		s.onStreamFrame(streamFrame{streamID: 3, offset: offset, dataLength: uint16(len(data)), dataBuffer: data})
		return s.err
	}

	payload := make([]byte, blockSizeBytes+33)
	payload[0] = 0x80
	for i := 4; i < len(payload); i++ {
		payload[i] = byte(i)
	}
	if err := onStreamFrame(1, payload[1:]); err != nil {
		t.Fatal(err)
	}
	if !s.pendingStreamMap.Contains(3) || v.stream != nil || v.calls != 0 {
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
		data := st.sequencer.GetReadableRegion()
		if len(data) != cap(data) || !bytes.Equal(data, payload[span.off:span.end]) {
			t.Fatalf("region %d: %d", span.off, len(data))
		}
		if st.flowController.bytesConsumed != uint64(span.off) || s.flowController.bytesConsumed != st.flowController.bytesConsumed {
			t.Fatal("credited undecoded prefix", span.off)
		}
		st.sequencer.MarkConsumed(uint64(span.consume))
	}
	if data := st.sequencer.GetReadableRegion(); len(data) != 0 {
		t.Fatal("unexpected decoder input")
	}
	if st.flowController.bytesConsumed != uint64(len(payload)) {
		t.Fatal("bad final accounting")
	}
	if err := onStreamFrame(uint64(len(payload)), []byte{1}); err != nil || v.calls != 2 {
		t.Fatal("missing decoder callback", v.calls, err)
	}
}

func TestInvalidMarkConsumedResetsOnlyStream(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	st.OnStreamFrame(streamFrame{dataLength: 4, dataBuffer: []byte("data")})
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	if len(st.sequencer.GetReadableRegion()) != 4 {
		t.Fatal("missing region")
	}
	st.sequencer.MarkConsumed(5)
	if s.err != nil || !st.rstSent || s.controlFrameManager.controlFrames.Size() != 2 ||
		s.controlFrameManager.controlFrames.At(1).rstStreamFrame.ietfErrorCode != rstStreamErrorCodeToIETFResetStreamErrorCode(rErrorProcessingStream) {
		t.Fatal("invalid consumption should only reset this stream", s.err, s.controlFrameManager.controlFrames)
	}
}

func TestDetachHandleKeepsTransport(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	st.setTestClientStream(nil, nil)
	st.WriteOrBufferData([]byte("before"), false)
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	detached := errors.New("request can be retried")
	st.ClientStream().OnError(detached)
	if st.ClientStream().(*testClientStream).err != detached || st.writeSideClosed || st.readSideClosed {
		t.Fatal("detachment must affect only the handle")
	}
	if st.rstSent || st.stopSendingSent || s.controlFrameManager.controlFrames.Size() != 0 {
		t.Fatal("GOAWAY reset transport")
	}
	s.writer.forceWriteBlocked = false
	f := s.scopedPacketFlusher()
	defer f.clear()
	s.onCanWrite()
	if len(f.conn.packetCreator.queuedFrames) != 1 || writtenStreamData(t, s, f.conn.packetCreator.queuedFrames[0]) != "before" || !st.isWaitingForAcks() {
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
			st.setTestClientStream(nil, nil)
			// Handle::OnClose detaches the proxy before the transport
			// necessarily receives its final ACK.
			handle := st
			st.ClientStream().(*testClientStream).close = func() { handle = nil }
			disconnect := func() {
				if handle != nil {
					handle.ResetWithError(resetErrorFromIETF(0x10c))
				}
			}
			st.WriteOrBufferData([]byte("request"), true)
			if err := st.session.err; err != nil {
				t.Fatal(err)
			}
			wire := s.quicConnection.captureOnCanWrite(s.stats.start)
			if s.err != nil || len(wire) == 0 || !st.finSent {
				t.Fatal("missing local FIN", s.err)
			}
			ack := func() {
				t.Helper()
				if err := s.onAckFrame(application, 1, &ackFrame{largestAcked: 1, packets: packetNumberQueue{{1, 2}}}, s.stats.start, s.stats.start); err != nil {
					t.Fatal(err)
				}
			}
			if tt.ackFirst {
				ack()
			}
			st.OnStreamFrame(streamFrame{dataLength: uint16(len(tt.payload)), dataBuffer: []byte(tt.payload), fin: true})
			if err := st.session.err; err != nil || !st.FinReceived() {
				t.Fatal("missing peer FIN", err)
			}
			end := uint64(len(tt.payload))
			if end != 0 {
				data, err := st.peekTestRegion(0)
				if err != nil || string(data) != tt.payload {
					t.Fatal("body", err)
				}
				if data, err := st.peekTestRegion(end); err != nil || len(data) != 0 {
					t.Fatal("unexpected early EOF", err)
				}
				st.sequencer.MarkConsumed(end - 1)
				if st.sequencer.isClosed() {
					t.Fatal("early EOF")
				}
				st.sequencer.MarkConsumed(1)
			}
			for i := 0; i < 2; i++ {
				if data, err := st.peekTestRegion(end); len(data) != 0 || err != io.EOF {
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
			if st.rstReceived || st.stopSendingSent || handle == nil {
				t.Fatal("EOF reset the stream or detached the handle")
			}
			if tt.peerReset {
				if err := s.processFrame(application, rstStreamFrame{streamID: st.id, byteOffset: end, ietfErrorCode: 0x10d}.quicFrame(), s.stats.start); err != nil {
					t.Fatal(err)
				}
				wantZombie := !tt.ackFirst
				if !st.rstReceived || handle != nil || st.isZombie() != wantZombie {
					t.Fatal("peer reset did not detach the handle at the expected ACK state")
				}
				disconnect()
				if !tt.ackFirst {
					ack()
				}
				if s.controlFrameManager.controlFrames.Size() != 0 || len(s.streamMap) != 0 || s.shouldKeepConnectionAlive() {
					t.Fatal("reset on detached stream")
				}
				return
			}
			disconnect()
			disconnect()
			if !tt.ackFirst {
				ack()
			}
			frames := s.controlFrameManager.testFrames()
			if s.shouldKeepConnectionAlive() {
				t.Fatal("detached proxy handle kept the session alive")
			}
			if len(s.streamMap) != 0 ||
				len(frames) != 2 ||
				frames[0].typ != frameStopSending ||
				frames[1].typ != frameRSTStream || frames[1].rstStreamFrame.byteOffset != 7 ||
				frames[0].stopSendingFrame.ietfErrorCode != 0x10c || frames[1].rstStreamFrame.ietfErrorCode != 0x10c {
				t.Fatalf("disconnect after EOF: %+v", frames)
			}
		})
	}
}

func TestProxyEOFOnConnectionClosed(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	st.setTestClientStream(nil, nil)
	st.OnStreamFrame(streamFrame{fin: true})
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	if _, err := st.peekTestRegion(0); err != io.EOF || st.readSideClosed {
		t.Fatal("lost handle at EOF", err)
	}
	s.closeConnection(qNoError, "session closed", sendConnectionClosePacket)
	if _, err := st.peekTestRegion(0); err != io.EOF || !st.readSideClosed {
		t.Fatal("lost a previously delivered EOF", err)
	}
	if err := st.testWrite([]byte{1}, false); err != s.Err() {
		t.Fatal("missing connection error on open write side", err)
	}
	if st.rstReceived || st.stopSendingSent {
		t.Fatal("closed connection became a stream reset")
	}
}

func TestProxyHandleResetThenStopSending(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	var callbacks int
	var closed bool
	st.SetClientStream(&testClientStream{Stream: st,
		data:      func() { t.Fatal("reset or close delivered as data") },
		closeRead: func() { callbacks++ },
		close: func() {
			callbacks++
			closed = st.WriteSideClosed() && st.rstSent && st.streamError == resetErrorFromIETF(0x10c)
		},
	})
	s.onRSTStream(rstStreamFrame{streamID: st.id, errorCode: rStreamCancelled, ietfErrorCode: 0x10c})
	if s.err != nil {
		t.Fatal(s.err)
	}
	if callbacks != 1 || closed || st.writeSideClosed || !st.readSideClosed || st.rstSent || st.stopSendingSent {
		t.Fatal("RESET_STREAM must only close the read side", callbacks, closed)
	}
	s.onStopSendingFrame(stopSendingFrame{streamID: st.id, errorCode: rStreamCancelled, ietfErrorCode: 0x10c})
	if s.err != nil || callbacks != 2 || !closed || !st.writeSideClosed || !st.rstSent || st.stopSendingSent {
		t.Fatal("STOP_SENDING must complete the close callback", s.err, callbacks, closed)
	}
}

// Mirror the request stream virtual methods independently. A RESET_STREAM
// is not a data notification and a half close is not OnClose.
type testClientStream struct {
	priorityUpdate func()
	*Stream
	err                            error
	data                           func()
	write, reset, closeRead, close func()
}

func (*testClientStream) OnInitialHeadersComplete(uint64, qpack.QuicHeaderList)  {}
func (*testClientStream) OnTrailingHeadersComplete(uint64, qpack.QuicHeaderList) {}
func (*testClientStream) OnBodyAvailable()                                       {}

func (v *testClientStream) MaybeSendPriorityUpdateFrame() {
	if v.priorityUpdate != nil {
		v.priorityUpdate()
	}
}

func (v *testClientStream) OnError(err error) { v.err, v.write = err, nil }

func (v *testClientStream) OnDataAvailable() {
	if v.data != nil {
		v.data()
	}
}

func (v *testClientStream) onDatagramReceived(*common.DataReader) {}
func (v *testClientStream) OnCanWrite() {
	v.Stream.OnCanWrite()
	if !v.HasBufferedData() && v.write != nil {
		v.write()
	}
}
func (v *testClientStream) onStreamReset(frame rstStreamFrame) {
	if v.reset != nil {
		v.reset()
	}
	v.Stream.onStreamReset(frame)
}
func (v *testClientStream) CloseReadSide() {
	v.Stream.CloseReadSide()
	if v.closeRead != nil {
		v.closeRead()
	}
}
func (v *testClientStream) OnClose() {
	if v.close != nil {
		v.close()
	}
	v.Stream.OnClose()
}

func (st *Stream) setTestClientStream(data func(), write func()) {
	st.SetClientStream(&testClientStream{Stream: st, data: data, write: write})
}
