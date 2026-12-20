package core

import (
	"errors"
	"os"
	"runtime"
	"testing"
	"time"
)

func TestProxyStopSendingAfterDrain(t *testing.T) {
	s := activeTestSession(t)
	st := s.createStream(0)
	st.AttachProxyHandle(nil)
	if err := st.onStopSending(resetErrorFromIETF(0x10c)); err != nil {
		t.Fatal(err)
	}
	// QuicChromiumClientStream::WriteStreamData returns !HasBufferedData.
	// Neither the DATA header nor its body can enter the closed write side.
	data := make([]byte, maxWriteSpan+1)
	n, err := st.WriteOrBufferBody([]byte{0, 0x80, 1, 0, 1}, data, false)
	if err != nil || n != len(data) || !st.TakeWriteCompletion() || st.TakeWriteCompletion() {
		t.Fatal("missing immediate completion", n, err)
	}
	if n, err := st.Write(data[1:]); n != len(data)-1 || err != nil {
		t.Fatal("continued DATA", n, err)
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
	st.AttachProxyHandle(nil)
	if err := st.WriteOrBufferData([]byte("sent"), false); err != nil {
		t.Fatal(err)
	}
	decoderPacket(t, s, false)

	// Bundling QPACK instructions releases the session lock. Run the
	// application write in that window, before RESET_STREAM is serialized.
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
	if !st.TakeWriteCompletion() || st.hasBufferedData() || st.readSideClosed {
		t.Fatal("late proxy write must complete without queuing data or closing the response")
	}
}

func TestProxyStopSendingDuringWrite(t *testing.T) {
	for _, end := range []string{"reset", "detach", "cancel"} {
		t.Run(end, func(t *testing.T) {
			s := activeTestSession(t)
			st := s.createStream(0)
			st.AttachProxyHandle(nil)
			body := make([]byte, maxWriteSpan+1)
			if n, err := st.WriteOrBufferBody([]byte{0, 0x80, 1, 0, 1}, body, false); err != nil || n != maxWriteSpan {
				t.Fatal("expected a partial admission", n, err)
			}
			if err := st.onStopSending(resetErrorFromIETF(0x100)); err != nil {
				t.Fatal(err)
			}
			if err := st.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := st.WaitForWriteDrain(); err != os.ErrDeadlineExceeded {
				t.Fatal("outstanding handle callback finished on STOP_SENDING", err)
			}
			if n, err := st.Write(body[maxWriteSpan:]); n != 0 || err != os.ErrDeadlineExceeded {
				t.Fatal("continued a blocked DATA frame", n, err)
			}
			if st.TakeWriteCompletion() || st.readSideClosed || !st.hasBufferedData() {
				t.Fatal("discarded pending callback or body")
			}
			if err := st.SetWriteDeadline(time.Time{}); err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			go func() { result <- st.WaitForWriteDrain() }()
			until := time.Now().Add(time.Second)
			for {
				s.mu.Lock()
				blocked := st.writeReady != nil
				s.mu.Unlock()
				if blocked {
					break
				}
				if time.Now().After(until) {
					t.Fatal("pending callback did not wait")
				}
				runtime.Gosched()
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
			select {
			case got := <-result:
				if got != want {
					t.Fatal("pending write", got, want)
				}
			case <-time.After(time.Second):
				t.Fatal("handle closure did not notify the waiting writer")
			}
			if want == nil || st.TakeWriteCompletion() || st.WaitForWriteDrain() != want {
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
	if n, err := st.Write([]byte{1}); n != 0 || err != want || want == nil {
		t.Fatal(n, err)
	}
	if st.CloseWrite() != want || st.WaitForWriteDrain() != want {
		t.Fatal("raw stream lost STOP_SENDING")
	}
}
