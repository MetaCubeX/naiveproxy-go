package core

import (
	"errors"
	"testing"
)

func TestProxyStopSendingAfterDrain(t *testing.T) {
	s := activeTestSession(t)
	st := s.createTestSpdyStream(0)
	st.setTestClientStream(nil, nil)
	if !st.onStopSending(resetErrorFromIETF(0x10c)) || st.session.err != nil {
		t.Fatal("STOP_SENDING", st.session.err)
	}
	// QuicChromiumClientStream::WriteStreamData returns !HasBufferedData.
	// Neither the DATA header nor its body can enter the closed write side.
	data := make([]byte, (64<<10)+1)
	st.WriteOrBufferBody(data, false)
	if s.err != nil || st.HasBufferedData() {
		t.Fatal("missing immediate completion", s.err)
	}
	st.WriteOrBufferData(data[1:], false)
	st.WriteOrBufferBody(nil, true)
	if s.err != nil {
		t.Fatal(s.err)
	}
	if !st.rstSent || !st.writeSideClosed || st.readSideClosed || st.finBuffered || st.sendBuffer.streamOffset != 0 {
		t.Fatal("STOP_SENDING changed read state or accepted more stream bytes")
	}
	st.OnStreamFrame(NewStreamFrame(st.id, false, 0, []byte("response")))
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	if data, err := st.peekTestRegion(0); err != nil || string(data) != "response" {
		t.Fatal("lost response", string(data), err)
	}
}

func TestProxyWriteDuringStopSending(t *testing.T) {
	s := activeTestSession(t)
	s.writer = &chromiumPacketWriter{pending: make(chan []byte, 1)}
	st := s.createTestSpdyStream(0)
	st.setTestClientStream(nil, nil)
	st.WriteOrBufferData([]byte("sent"), false)
	if err := st.session.err; err != nil {
		t.Fatal(err)
	}
	decoderPacket(t, s, false)

	// Reenter the stream during QPACK bundling, before RESET_STREAM is serialized.
	s.application = &bundleApplication{write: func() {
		st.WriteOrBufferBody([]byte("late"), false)
	}}
	stop := stopSendingFrame{streamID: st.id, ietfErrorCode: 0x10c}.quicFrame()
	if err := s.receiveTestFrames(t, 1, stop); err != nil || len(s.writer.pending) != 1 {
		t.Fatal("missing response to STOP_SENDING", err)
	}
	_, frames := readApplicationFrames(t, s, <-s.writer.pending)
	reset := frames[len(frames)-1]
	if reset.typ != frameRSTStream || reset.rstStreamFrame.streamID != st.id || reset.rstStreamFrame.byteOffset != 4 ||
		st.sendBuffer.streamBytesWritten != reset.rstStreamFrame.byteOffset {
		t.Fatalf("sent %d bytes, reset %+v", st.sendBuffer.streamBytesWritten, reset)
	}
	if st.HasBufferedData() || st.readSideClosed {
		t.Fatal("late proxy write must complete without queuing data or closing the response")
	}
}

func TestProxyStopSendingDuringWrite(t *testing.T) {
	for _, end := range []string{"reset", "detach", "cancel"} {
		t.Run(end, func(t *testing.T) {
			s := activeTestSession(t)
			st := s.createTestSpdyStream(0)
			st.setTestClientStream(nil, func() { t.Error("cancelled write completed successfully") })
			body := make([]byte, (64<<10)+1)
			st.WriteOrBufferBody(body, false)
			if s.err != nil || st.sendBuffer.streamOffset != uint64(len(body)+len(SerializeDataFrameHeader(uint64(len(body))))) {
				t.Fatal("expected the complete DATA frame", st.sendBuffer.streamOffset, s.err)
			}
			if !st.onStopSending(resetErrorFromIETF(0x100)) || st.session.err != nil {
				t.Fatal("STOP_SENDING", st.session.err)
			}
			if st.readSideClosed || !st.HasBufferedData() {
				t.Fatal("STOP_SENDING discarded pending data or closed the read side")
			}
			if st.streamError != resetErrorFromIETF(0x100) {
				t.Fatal("lost STOP_SENDING code", st.streamError)
			}
			switch end {
			case "reset":
				st.onStreamReset(rstStreamFrame{streamID: st.id, ietfErrorCode: 0x10c, errorCode: rStreamCancelled})
				if s.err != nil {
					t.Fatal(s.err)
				}
			case "detach":
				detached := errors.New("GOAWAY")
				st.ClientStream().OnError(detached)
				if st.ClientStream().(*testClientStream).err != detached {
					t.Fatal("missing handle error")
				}
			case "cancel":
				st.CancelRead(0x10c)
			}
			if !st.rstSent || !st.writeSideClosed || s.err != nil {
				t.Fatal("lost STOP_SENDING state", s.err)
			}
		})
	}
}

func TestNonProxyStopSending(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	if !st.onStopSending(resetErrorFromIETF(0x10c)) || st.session.err != nil {
		t.Fatal("STOP_SENDING", st.session.err)
	}
	st.WriteOrBufferData([]byte{1}, false)
	if st.streamError != resetErrorFromIETF(0x10c) || !st.writeSideClosed || st.HasBufferedData() || s.err != nil {
		t.Fatal("write after STOP_SENDING", st.streamError, s.err)
	}
}
