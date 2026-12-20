package http2

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

func checkProxyState(t *testing.T, st testutil.Stream, wantConnected, wantIdle bool) {
	t.Helper()
	stream := st.(spdy.ClientStream)
	connected := !stream.IsClosed()
	idle := connected && stream.ReadBufferEmpty() && stream.IsOpen()
	if connected != wantConnected || idle != wantIdle {
		t.Fatalf("stream %d: connected=%t idle=%t, want %t %t", st.(*Stream).ID(), connected, idle, wantConnected, wantIdle)
	}
}

func TestPreambleSocketState(t *testing.T) {
	var f wire.Framer
	s, server := pipeSession(t, nil)
	opened := startOpen(context.Background(), s, testutil.Request{
		Headers: common.Headers{
			{Name: ":method", Value: "GET"}, {Name: ":authority", Value: "proxy.example"},
			{Name: ":scheme", Value: "https"}, {Name: ":path", Value: "/style.css"},
		},
		Priority: spdy.Highest, EndStream: true,
	})
	if h := frame(t, server); h[3] != byte(decoder.Headers) || h[4]&1 == 0 {
		t.Fatalf("missing preamble END_STREAM: %x", h)
	}
	st := expectOpen(t, opened)
	sendFrames(t, server, f.SerializeUnknown(wire.NewUnknownIR(1, decoder.Headers, 4, []byte{0x88})),
		f.SerializeData(wire.NewDataIR(1, []byte("body{}"))))
	readResponse(t, st, 200)
	// A non-root preamble stops after one successful read. Even with an
	// empty queue the locally half-closed stream is not an idle socket.
	var data [6]byte
	if _, err := io.ReadFull(st, data[:]); err != nil || string(data[:]) != "body{}" {
		t.Fatal(data, err)
	}
	checkProxyState(t, st, true, false)
	_ = st.Close()
	checkPaddedReset(t, server, 1, decoder.Cancel)
	checkProxyState(t, st, false, false)
	if !s.CanOpenStream() {
		t.Fatal("cancelled preamble closed the shared session")
	}
}

func TestTunnelSocketState(t *testing.T) {
	var f wire.Framer
	s, server := pipeSession(t, nil)
	st := openStream(t, s, server, 1)
	sendFrames(t, server, f.SerializeUnknown(wire.NewUnknownIR(1, decoder.Headers, 4, []byte{0x88})))
	readResponse(t, st, 200)
	checkProxyState(t, st, true, true)
	sendFrames(t, server, f.SerializeData(wire.NewDataIR(1, []byte("ab"))))
	var b [1]byte
	if _, err := io.ReadFull(st, b[:]); err != nil || b[0] != 'a' {
		t.Fatal(b, err)
	}
	checkProxyState(t, st, true, false)
	if _, err := io.ReadFull(st, b[:]); err != nil || b[0] != 'b' {
		t.Fatal(b, err)
	}
	checkProxyState(t, st, true, true)
	// net.Pipe withholds the client's FIN, keeping the stream in the
	// remote half-closed state until we read that frame.
	stream := st.(*Stream)
	read := make(chan writeResult, 1)
	go func() { n, err := st.Read(b[:]); read <- writeResult{n, err} }()
	waitForPendingRead(t, stream)
	sendFrames(t, server, f.SerializeData(&wire.DataIR{StreamID: 1, Data: nil, Fin: true}))
	expectWrite(t, read, 0, io.EOF)
	// A later ReadIfReady has no data and the local FIN is still in flight.
	s.mu.Lock()
	n, err := stream.readIfReady(b[:])
	s.mu.Unlock()
	if n != 0 || err != base.ERR_IO_PENDING {
		t.Fatal("read after remote FIN", n, err)
	}
	checkProxyState(t, st, true, false)
	// Hold the last byte on net.Pipe so the automatic FIN has started
	// but OnClose cannot have detached the stream yet.
	var fin [9]byte
	if _, err := io.ReadFull(server, fin[:8]); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("late")); !errors.Is(err, ErrResponseComplete) {
		t.Fatalf("write during automatic FIN: %v", err)
	}
	if _, err := io.ReadFull(server, fin[8:]); err != nil || fin != [9]byte{4: 1, 8: 1} {
		t.Fatalf("FIN %x: %v", fin, err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	checkProxyState(t, st, false, false)
	other := openStream(t, s, server, 3)
	sendFrames(t, server, f.SerializeUnknown(wire.NewUnknownIR(3, decoder.Headers, 4, []byte{0x88})))
	readResponse(t, other, 200)
	checkProxyState(t, other, true, true)
	_ = s.Close()
	checkProxyState(t, other, false, false)
}

func TestResetWhileFastOpenWriteIsPending(t *testing.T) {
	var f wire.Framer
	s, server := pipeSession(t, f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.InitialWindowSize: 0}}))
	st := openStream(t, s, server, 1).(*Stream)
	// A fast-open tunnel can already be writing while its response header
	// callback is pending. Hold the write on stream flow control.
	written := startWrite(st, []byte("early"))
	deadline := time.Now().Add(2 * time.Second)
	for {
		s.mu.Lock()
		blocked := st.sendStalledByFlowControl
		s.mu.Unlock()
		if blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("early write did not block")
		}
		time.Sleep(time.Millisecond)
	}
	sendFrames(t, server, f.SerializeRstStream(wire.NewRstStreamIR(1, decoder.RefusedStream)))
	if _, err := st.ReadResponse(context.Background()); err != base.ERR_HTTP2_SERVER_REFUSED_STREAM {
		t.Fatalf("response headers: %v", err)
	}
	// The caller may tear down the failed socket before Write resumes.
	_ = st.Close()
	expectWrite(t, written, 0, base.ERR_CONNECTION_CLOSED)
}

func TestWriteWhileResponseEnds(t *testing.T) {
	for _, code := range []decoder.ErrorCode{decoder.NoError, decoder.Cancel} {
		var f wire.Framer
		s, server := pipeSession(t, f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.InitialWindowSize: 1}}))
		st := openStream(t, s, server, 1)
		sendFrames(t, server, f.SerializeHeaders(wire.NewHeadersIR(1, statusBlock("200"))))
		readResponse(t, st, 200)
		// Keep the second byte stalled until the reset consumes the callback.
		written := startWrite(st, []byte("ab"))
		checkFrame(t, server, "00000100000000000161")
		sendFrames(t, server, f.SerializeData(&wire.DataIR{StreamID: 1, Data: []byte("reply"), Fin: true}),
			f.SerializeRstStream(wire.NewRstStreamIR(1, code)))
		select {
		case result := <-written:
			if !errors.Is(result.err, base.ERR_CONNECTION_CLOSED) || errors.Is(result.err, ErrResponseComplete) != (code == decoder.NoError) {
				t.Fatalf("reset %d: pending write returned %v", code, result.err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("write blocked after reset")
		}
		if _, err := st.Write([]byte("late")); !errors.Is(err, base.ERR_SOCKET_NOT_CONNECTED) || errors.Is(err, ErrResponseComplete) != (code == decoder.NoError) {
			t.Fatalf("reset %d: late write returned %v", code, err)
		}
		if b, err := io.ReadAll(st); err != nil || string(b) != "reply" {
			t.Fatalf("reset %d: read %q, %v", code, b, err)
		}
	}
}

func TestCloseWriteBeforePeerEndStream(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"complete", nil},
		{"reset", base.ERR_HTTP2_PROTOCOL_ERROR},
		{"transport error", io.ErrUnexpectedEOF},
		{"deadline", os.ErrDeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var f wire.Framer
			s, server := pipeSession(t, nil)
			st := openStream(t, s, server, 1).(*Stream)
			sendFrames(t, server, f.SerializeUnknown(wire.NewUnknownIR(1, decoder.Headers, 4, []byte{0x88})))
			readResponse(t, st, 200)
			read := make(chan writeResult, 1)
			go func() {
				n, err := st.Read(make([]byte, 1))
				// NaiveConnection::OnPullError disconnects both endpoints.
				_ = st.Close()
				read <- writeResult{n, err}
			}()
			waitForPendingRead(t, st)
			fin := make(chan writeResult, 1)
			go func() { fin <- writeResult{0, st.CloseWrite()} }()
			// Hold DoWriteComplete behind the last byte of the outbound FIN.
			// The peer's END_STREAM can reach the session lock first.
			var header [9]byte
			if _, err := io.ReadFull(server, header[:8]); err != nil {
				t.Fatal(err)
			}
			s.mu.Lock()
			s.OnStreamEnd(1)
			pending := st.userBuffer != nil && st.readCount == int(base.ERR_IO_PENDING)
			switch tc.want {
			case base.ERR_HTTP2_PROTOCOL_ERROR:
				s.OnRstStream(1, decoder.Cancel)
			case io.ErrUnexpectedEOF:
				s.abort(io.ErrUnexpectedEOF)
			}
			s.mu.Unlock()
			if !pending {
				t.Fatal("delivered EOF before the FIN write completed")
			}
			if tc.want == os.ErrDeadlineExceeded {
				// A timed-out in-flight frame is still owned by the shared
				// transport. Complete it only after the caller has returned.
				_ = st.SetWriteDeadline(time.Now())
				expectWrite(t, fin, 0, tc.want)
			}
			if _, err := io.ReadFull(server, header[8:]); err != nil || header != [9]byte{4: 1, 8: 1} {
				t.Fatalf("FIN %x: %v", header, err)
			}
			expectWrite(t, read, 0, io.EOF)
			if tc.want != os.ErrDeadlineExceeded {
				expectWrite(t, fin, 0, tc.want)
			}

			if tc.want != io.ErrUnexpectedEOF {
				// A clean shutdown must not queue RST_STREAM or another FIN.
				_ = openStream(t, s, server, 3)
			}
		})
	}
}

func (st *Stream) ID() uint64 {
	st.session.mu.Lock()
	defer st.session.mu.Unlock()
	return uint64(st.streamID)
}

type earlyResponseDelegate struct {
	stream      *Stream
	closeOnSent bool
	events      []string
}

func (d *earlyResponseDelegate) OnHeadersSent() {
	d.events = append(d.events, "sent")
	if d.closeOnSent {
		_ = d.stream.Close()
	}
}

func (d *earlyResponseDelegate) OnHeadersReceived(*common.HttpHeaderBlock) {
	d.events = append(d.events, "received")
}
func (d *earlyResponseDelegate) OnClose(error) { d.events = append(d.events, "closed") }

func TestResponseBeforeHeadersWriteCompletion(t *testing.T) {
	for _, closeOnSent := range []bool{false, true} {
		s := writeTestSession(t, &shortFrameConn{}, 100)
		st := newStream(s, spdy.DefaultPriority, 100, 100)
		st.streamID = 1
		s.activeStreams[1] = st
		s.inFlightWriteStream, s.inFlightWriteFrameType = st, decoder.Headers
		d := &earlyResponseDelegate{stream: st, closeOnSent: closeOnSent}
		st.SetDelegate(d)
		s.mu.Lock()
		st.onHeadersReceived(statusBlock("200"))
		st.onFrameWriteComplete(decoder.Headers, 10)
		s.mu.Unlock()
		want := "sent received"
		if closeOnSent {
			want = "sent"
		}
		if got := strings.Join(d.events, " "); got != want {
			t.Fatalf("close on sent %t: events %q, want %q", closeOnSent, got, want)
		}
	}
}

func TestFastOpenCancelsReadIfReadyBeforeData(t *testing.T) {
	s := writeTestSession(t, &shortFrameConn{}, 100)
	st := newStream(s, spdy.DefaultPriority, 100, 100)
	st.streamID, st.headersSent, st.ioState = 1, true, stateOpen
	s.activeStreams[1] = st

	var buf [4]byte
	n, err := st.ReadWithPendingHeaders(buf[:], func() error {
		if !st.readCallback || st.userBuffer != nil {
			t.Fatal("ReadIfReady must wait without retaining the caller's buffer")
		}
		return os.ErrDeadlineExceeded
	})
	if n != 0 || err != os.ErrDeadlineExceeded || st.readCallback {
		t.Fatalf("failed to cancel readiness: %d %v %t", n, err, st.readCallback)
	}
	st.spdyProxyClientSocket.onDataReceived(spdy.NewBuffer([]byte("data")))
	if buf != [4]byte{} || st.readBufferQueue.TotalSize() != 4 {
		t.Fatalf("late data reached a cancelled read: %q", buf)
	}
	if n, err := st.Read(buf[:]); n != 4 || err != nil || string(buf[:]) != "data" {
		t.Fatalf("retry returned %q, %v", buf[:n], err)
	}
}

func TestFastOpenResetBeforeHeadersCompletesPendingRead(t *testing.T) {
	s := writeTestSession(t, &shortFrameConn{}, 100)
	st := newStream(s, spdy.DefaultPriority, 100, 100)
	st.streamID, st.headersSent, st.ioState = 1, true, stateOpen
	s.activeStreams[1] = st

	var buf [1]byte
	n, err := st.ReadWithPendingHeaders(buf[:], func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if !st.readCallback || st.userBuffer != nil {
			t.Fatal("expected a pending Fast Open read")
		}
		s.closeActiveStream(1, base.ERR_HTTP2_SERVER_REFUSED_STREAM)
		if st.readCallback || st.readCount != 0 {
			t.Fatalf("OnClose left a pending read before HEADERS: callback=%t count=%d", st.readCallback, st.readCount)
		}
		if st.endStreamState != endStreamReceived || len(s.manual().tasks) != 0 {
			t.Fatal("OnClose must complete the read with EOF without scheduling another FIN")
		}
		return io.EOF
	})
	if n != 0 || err != io.EOF {
		t.Fatalf("pending read: %d, %v", n, err)
	}
	if _, err := st.ReadResponse(context.Background()); err != base.ERR_HTTP2_SERVER_REFUSED_STREAM {
		t.Fatalf("response callback lost the stream error: %v", err)
	}
}

func TestSocketDrainsReadBufferAfterStreamClose(t *testing.T) {
	s := writeTestSession(t, &shortFrameConn{}, 100)
	st := newStream(s, spdy.DefaultPriority, 100, 100)
	st.streamID, st.headersSent, st.ioState = 1, true, stateOpen
	s.activeStreams[1] = st
	socket := &st.spdyProxyClientSocket
	st.onHeadersReceived(statusBlock("200"))
	st.onDataReceived(spdy.NewBuffer([]byte("body")))
	st.onDataReceived(nil)
	s.closeActiveStream(1, nil)
	if socket.spdyStream != nil || socket.IsOpen() || !socket.IsClosed() || socket.ReadBufferEmpty() {
		t.Fatal("OnClose must detach the stream and preserve the socket's queued data")
	}
	s.runPostedTasks()
	socket.maybeSendEndStream()
	if !s.writeQueue.isEmpty() {
		t.Fatal("detached socket sent a late END_STREAM")
	}
	if err := socket.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if body, err := io.ReadAll(socket); err != nil || string(body) != "body" {
		t.Fatalf("read after stream close: %q, %v", body, err)
	}
	if err := socket.Close(); err != nil {
		t.Fatal(err)
	}
}
