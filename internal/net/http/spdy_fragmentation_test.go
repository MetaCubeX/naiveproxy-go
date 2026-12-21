package http

import (
	"bytes"
	"encoding/binary"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"io"
	"testing"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

func waitForPendingRead(t *testing.T, st *testSpdyStream) {
	t.Helper()
	s := st.session
	deadline := time.Now().Add(time.Second)
	for {
		var waiting bool
		s.call(func() {
			waiting = st.userBuffer != nil
		})
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("read did not pend")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPendingReadFollowsDataCallbacks(t *testing.T) {
	var f wire.Framer
	s, server := pipeSession(t, nil)
	st := openStream(t, s, server, 1).(*testSpdyStream)
	sendFrames(t, server, f.SerializeUnknown(wire.NewUnknownIR(1, decoder.Headers, 4, []byte{0x88})))
	readResponse(t, st, 200)
	for _, size := range []int{2, 64 << 10} {
		buf := make([]byte, size)
		done := make(chan writeResult, 1)
		go func() { n, err := st.Read(buf); done <- writeResult{n, err} }()
		waitForPendingRead(t, st)

		// One socket read delivers three DATA callbacks. The pending Read
		// completes in the first, while a later synchronous Read can span both
		// queued DATA frames and any remainder of the first.
		sendFrames(t, server, bytes.Join([][]byte{
			f.SerializeData(wire.NewDataIR(1, []byte("abc"))),
			f.SerializeData(paddedDataIR(1, []byte("12345"), false, 2)),
			f.SerializeData(wire.NewDataIR(1, []byte("XYZ"))),
			f.SerializePing(wire.NewPingIR(7)),
		}, nil))
		checkFrame(t, server, "0000080601000000000000000000000007")
		want := "abc"
		if size < len(want) {
			want = want[:size]
		}
		result := <-done
		if result.err != nil || string(buf[:result.n]) != want {
			t.Fatalf("read %q %v, want %q", buf[:result.n], result.err, want)
		}
		tail := make([]byte, 64<<10)
		n, err := st.Read(tail)
		if err != nil || string(tail[:n]) != "abc12345XYZ"[len(want):] {
			t.Fatalf("queued read %q %v", tail[:n], err)
		}
	}
}

func TestReadIfReadyDuringResponse(t *testing.T) {
	var f wire.Framer
	s, server := pipeSession(t, nil)
	st := openStream(t, s, server, 1).(*testSpdyStream)
	var buf [32]byte
	ready := make(chan writeResult, 1)
	s.call(func() {
		n, err := st.readIfReady(buf[:], func(n int, err error) { ready <- writeResult{n, err} })
		if err != base.ERR_IO_PENDING {
			ready <- writeResult{n, err}
		}
	})
	sendFrames(t, server, bytes.Join([][]byte{
		f.SerializeHeaders(wire.NewHeadersIR(1, statusBlock("200"))),
		f.SerializeData(wire.NewDataIR(1, []byte("a"))),
		f.SerializeData(wire.NewDataIR(1, []byte("bc"))),
		f.SerializeData(wire.NewDataIR(1, []byte("de"))),
		f.SerializePing(wire.NewPingIR(7)),
	}, nil))
	checkFrame(t, server, "0000080601000000000000000000000007")
	expectWrite(t, ready, 0, nil)
	if buf != [32]byte{} {
		t.Fatal("ReadIfReady consumed unverified bytes")
	}
	readResponse(t, st, 200)
	if n, err := st.Read(buf[:]); err != nil || string(buf[:n]) != "abcde" {
		t.Fatal(n, err, buf)
	}
}

func TestWindowUpdatesFollowBufferConsumption(t *testing.T) {
	var f wire.Framer
	for _, discard := range []bool{false, true} {
		s, server := pipeSession(t, nil)
		st := openStream(t, s, server, 1).(*testSpdyStream)
		sendFrames(t, server, bytes.Join([][]byte{
			f.SerializeUnknown(wire.NewUnknownIR(1, decoder.Headers, 4, []byte{0x88})),
			f.SerializeData(wire.NewDataIR(1, []byte("abc"))),
			f.SerializeData(wire.NewDataIR(1, []byte("12345"))),
			f.SerializeData(wire.NewDataIR(1, []byte("XYZ"))),
			f.SerializePing(wire.NewPingIR(7)),
		}, nil))
		readResponse(t, st, 200)
		checkFrame(t, server, "0000080601000000000000000000000007")
		s.call(func() {
			s.lastRecvWindowUpdate = chromium.TimeTicksNow().Add(-timeToBufferSmallWindowUpdates)
			st.lastRecvWindowUpdate = s.lastRecvWindowUpdate
		})
		if discard {
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
		} else {
			var dst [10]byte
			if n, err := st.Read(dst[:]); err != nil || n != 10 || string(dst[:]) != "abc12345XY" {
				t.Fatal(n, err, dst)
			}
			if _, err := io.ReadFull(st, dst[:1]); err != nil || dst[0] != 'Z' {
				t.Fatal(err)
			}
		}
		// SpdyReadQueue partially consumes its last buffer before destroying
		// complete ones. Clear destroys all buffered fragments in FIFO order.
		want := uint32(2)
		if discard {
			want = 3
		}
		for _, id := range []uint32{0, 1} {
			if got := frame(t, server); !bytes.Equal(got, f.SerializeWindowUpdate(wire.NewWindowUpdateIR(id, int32(want)))) {
				t.Fatalf("discard=%t WINDOW_UPDATE %x, want %d/%d", discard, got, id, want)
			}
		}
		if discard {
			checkPaddedReset(t, server, 1, decoder.Cancel)
		}
	}
}

func TestSettingsResumeActiveStreamsInIDOrder(t *testing.T) {
	var f wire.Framer
	s, server := pipeSession(t, f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.InitialWindowSize: 0}}))
	const count = 12
	streams := make([]*testSpdyStream, count)
	for i := range streams {
		streams[i] = openStream(t, s, server, uint32(i*2+1)).(*testSpdyStream)
	}
	s.call(func() {
		// Deliberately queue in reverse order. SETTINGS iterates the active
		// stream map, whereas a session WINDOW_UPDATE uses the stall queue.
		for i := len(streams) - 1; i >= 0; i-- {
			st := streams[i]
			st.SendData([]byte{byte(i)}, spdy.MoreDataToSend)
		}
	})
	sendFrames(t, server, f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.InitialWindowSize: 1}}))
	checkFrame(t, server, "000000040100000000")
	for i := range streams {
		got := frame(t, server)
		id := binary.BigEndian.Uint32(got[5:])
		if id != uint32(i*2+1) || got[3] != byte(decoder.Data) || len(got) != 10 || got[9] != byte(i) {
			t.Fatalf("position %d got frame %x", i, got)
		}
	}
}

func TestSessionStallQueueRetainsEarlierStreamIDs(t *testing.T) {
	// A and B are initially stream-stalled in that order. A one-byte
	// update resumes A and exhausts the connection window. When A re-enters
	// the stall queue, its previous ID still precedes B in the session FIFO.
	var f wire.Framer
	s, server := pipeSession(t, f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.InitialWindowSize: 0}}))
	a := openStream(t, s, server, 1).(*testSpdyStream)
	b := openStream(t, s, server, 3).(*testSpdyStream)
	s.call(func() {
		s.sessionSendWindowSize = 1
		a.SendData([]byte("AB"), spdy.MoreDataToSend)
		b.SendData([]byte("C"), spdy.MoreDataToSend)
	})
	sendFrames(t, server, f.SerializeWindowUpdate(wire.NewWindowUpdateIR(1, int32(1))))
	checkFrame(t, server, "00000100000000000141")
	// Wait for DoWriteComplete, which queues A's second fragment.
	deadline := time.Now().Add(time.Second)
	for {
		var stalled bool
		s.call(func() {
			stalled = a.sendStalledByFlowControl
		})
		if stalled {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("A did not stall again")
		}
		time.Sleep(time.Millisecond)
	}
	sendFrames(t, server, f.SerializeWindowUpdate(wire.NewWindowUpdateIR(3, int32(1))), f.SerializeWindowUpdate(wire.NewWindowUpdateIR(1, int32(1))), f.SerializeWindowUpdate(wire.NewWindowUpdateIR(0, int32(1))))
	checkFrame(t, server, "00000100000000000142")
	sendFrames(t, server, f.SerializeWindowUpdate(wire.NewWindowUpdateIR(0, int32(1))))
	checkFrame(t, server, "00000100000000000343")
}

func TestPostEndStreamAfterReadCallbacks(t *testing.T) {
	var f wire.Framer
	s, server := pipeSession(t, nil)
	a := openStream(t, s, server, 1)
	b := openStream(t, s, server, 3).(*testSpdyStream)
	sendFrames(t, server, f.SerializeUnknown(wire.NewUnknownIR(1, decoder.Headers, 4, []byte{0x88})))
	readResponse(t, a, 200)
	s.call(func() {
		b.sendWindowSize = 0
		b.SendData([]byte{'b'}, spdy.MoreDataToSend)
	})
	// OnDataReceived(nullptr) posts MaybeSendEndStream. A later
	// WINDOW_UPDATE in this same DoReadComplete immediately resumes B.
	// B's DATA is therefore in the queue before A's automatic FIN.
	sendFrames(t, server, bytes.Join([][]byte{
		f.SerializeData(&wire.DataIR{StreamID: 1, Data: nil, Fin: true}),
		f.SerializeWindowUpdate(wire.NewWindowUpdateIR(3, int32(1))),
	}, nil))
	checkFrame(t, server, "00000100000000000362")
	checkFrame(t, server, "000000000100000001")
}

func TestAbortWithPendingReadAndStalledWrite(t *testing.T) {
	var f wire.Framer
	s, server := pipeSession(t, f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.InitialWindowSize: 0}}))
	st := openStream(t, s, server, 1).(*testSpdyStream)
	second := openStream(t, s, server, 3).(*testSpdyStream)
	sendFrames(t, server, f.SerializeUnknown(wire.NewUnknownIR(1, decoder.Headers, 4, []byte{0x88})),
		f.SerializeUnknown(wire.NewUnknownIR(3, decoder.Headers, 4, []byte{0x88})),
		f.SerializeData(wire.NewDataIR(3, []byte("still readable"))),
		f.SerializePing(wire.NewPingIR(7)))
	readResponse(t, st, 200)
	readResponse(t, second, 200)
	checkFrame(t, server, "0000080601000000000000000000000007")

	sent := startWrite(st, make([]byte, 64<<10))
	read := make(chan writeResult, 1)
	go func() { n, err := st.Read(make([]byte, 64<<10)); read <- writeResult{n, err} }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		var pending bool
		s.call(func() { pending = st.userBuffer != nil && st.sendStalledByFlowControl })
		if pending {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no pending read and stalled write")
		}
		time.Sleep(time.Millisecond)
	}
	var retainedRead, retainedWrite bool
	var stalled, active int
	s.call(func() {
		s.abort(base.ERR_CONNECTION_RESET)
		retainedRead, retainedWrite = st.userBuffer != nil, st.pendingSendData != nil
		stalled, active = s.streamSendUnstallQueue[st.priority].Size(), len(s.activeStreams)
	})
	if retainedRead || retainedWrite || stalled != 0 || active != 0 {
		t.Errorf("read=%t write=%t stalled=%d active=%d", retainedRead, retainedWrite, stalled, active)
	}
	expectWrite(t, sent, 0, base.ERR_CONNECTION_CLOSED)
	expectWrite(t, read, 0, io.EOF)
	// SpdyProxyClientSocket keeps already queued DATA across OnClose.
	if data, err := io.ReadAll(second); err != nil || string(data) != "still readable" {
		t.Fatalf("lost queued response %q: %v", data, err)
	}
}
