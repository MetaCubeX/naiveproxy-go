package core

import (
	"errors"
	"testing"
)

func TestProxyStopSendingAfterDrain(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	st.AttachProxyHandle(nil, nil)
	if err := st.onStopSending(resetErrorFromIETF(0x10c)); err != nil {
		t.Fatal(err)
	}
	// QuicChromiumClientStream::WriteStreamData returns !HasBufferedData.
	// Neither the DATA header nor its body can enter the closed write side.
	data := make([]byte, (64<<10)+1)
	n, err := st.WriteOrBufferBody([]byte{0, 0x80, 1, 0, 1}, data, false)
	if err != nil || n != len(data) || st.hasBufferedData() {
		t.Fatal("missing immediate completion", n, err)
	}
	if err := st.WriteOrBufferData(data[1:], false); err != nil {
		t.Fatal("continued DATA", err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if !st.rstSent || !st.writeSideClosed || st.readSideClosed || st.finBuffered || st.sendBuffer.streamOffset != 0 {
		t.Fatal("STOP_SENDING changed read state or accepted more stream bytes")
	}
	if err := st.onStreamFrame(quicFrame{typ: fStream, data: []byte("response")}); err != nil {
		t.Fatal(err)
	}
	if data, err := st.PeekRegion(0); err != nil || string(data) != "response" {
		t.Fatal("lost response", string(data), err)
	}
}

func TestProxyWriteDuringStopSending(t *testing.T) {
	s, _, st := decoderWriteSession(t)
	st.AttachProxyHandle(nil, nil)
	if err := st.WriteOrBufferData([]byte("sent"), false); err != nil {
		t.Fatal(err)
	}
	decoderPacket(t, s, false)

	// Reenter the stream during QPACK bundling, before RESET_STREAM is serialized.
	s.application = &bundleApplication{write: func() {
		if n, err := st.WriteOrBufferBody([]byte{0, 4}, []byte("late"), false); err != nil || n != 4 {
			t.Fatal(n, err)
		}
	}}
	stop := quicFrame{typ: fStopSending, id: st.id, value: 0x10c}
	if err := s.receiveTestFrames(t, 1, stop); err != nil || len(s.writer.pending) != 1 {
		t.Fatal("missing response to STOP_SENDING", err)
	}
	_, frames := readApplicationFrames(t, s, <-s.writer.pending)
	reset := frames[len(frames)-1]
	if reset.typ != fRSTStream || reset.id != st.id || reset.offset != 4 || st.sendBuffer.streamBytesWritten != reset.offset {
		t.Fatalf("sent %d bytes, reset %+v", st.sendBuffer.streamBytesWritten, reset)
	}
	if st.hasBufferedData() || st.readSideClosed {
		t.Fatal("late proxy write must complete without queuing data or closing the response")
	}
}

func TestProxyStopSendingDuringWrite(t *testing.T) {
	for _, end := range []string{"reset", "detach", "cancel"} {
		t.Run(end, func(t *testing.T) {
			s := activeTestSession(t)
			st := s.createStream(0)
			st.AttachProxyHandle(nil, func() { t.Error("cancelled write completed successfully") })
			body := make([]byte, (64<<10)+1)
			if n, err := st.WriteOrBufferBody([]byte{0, 0x80, 1, 0, 1}, body, false); err != nil || n != len(body) {
				t.Fatal("expected the complete DATA frame", n, err)
			}
			if err := st.onStopSending(resetErrorFromIETF(0x100)); err != nil {
				t.Fatal(err)
			}
			if st.readSideClosed || !st.hasBufferedData() {
				t.Fatal("STOP_SENDING discarded pending data or closed the read side")
			}
			want := st.WriteErr()
			switch end {
			case "reset":
				s.mu.Lock()
				err := st.onStreamReset(quicFrame{typ: fRSTStream, id: st.id, value: 0x10c, resetCode: rStreamCancelled})
				s.mu.Unlock()
				if err != nil {
					t.Fatal(err)
				}
			case "detach":
				want = errors.New("GOAWAY")
				st.DetachHandle(want)
			case "cancel":
				st.CancelRead(0x10c)
			}
			if want == nil || st.WriteErr() != want {
				t.Fatal("lost terminal handle error", want)
			}
		})
	}
}

func TestNonProxyStopSending(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	if err := st.onStopSending(resetErrorFromIETF(0x10c)); err != nil {
		t.Fatal(err)
	}
	want := st.WriteErr()
	if err := st.WriteOrBufferData([]byte{1}, false); err != want || want == nil {
		t.Fatal(err)
	}
	if st.CloseWrite() != want {
		t.Fatal("raw stream lost STOP_SENDING")
	}
}
