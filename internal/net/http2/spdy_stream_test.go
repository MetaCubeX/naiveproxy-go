package http2

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"strconv"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

func statusBlock(status string) *common.HttpHeaderBlock {
	return headerblock.New(common.Headers{{Name: ":status", Value: status}})
}

func TestStreamStates(t *testing.T) {
	// spdy_stream.h keeps the push reservation even when ENABLE_PUSH is 0.
	for n, state := range []streamState{stateIdle, stateOpen, stateHalfClosedLocal, stateHalfClosedRemote, stateReservedRemote, stateClosed} {
		st := Stream{ioState: state}
		if int(state) != n || st.isClosed() != (n == 5) || st.isOpen() != (n == 1) ||
			st.isLocallyClosed() != (n == 2 || n == 5) || st.isRemoteClosed() != (n == 3) {
			t.Errorf("SpdyStream state %d has value %d or wrong open/close flags", n, state)
		}
	}
	if moreDataToSend != 0 || noMoreDataToSend != 1 {
		t.Fatal("SpdySendStatus values changed")
	}
}

func TestStreamDelegateLifetime(t *testing.T) {
	st := newStream(new(Session), spdy.DefaultPriority, 100, 100)
	socket := &st.spdyProxyClientSocket
	if st.delegate != socket || socket.spdyStream != st {
		t.Fatal("proxy delegate was not installed")
	}
	st.streamID = 1
	st.onClose(base.ERR_ABORTED)
	if st.delegate != nil || socket.spdyStream != nil || st.streamID != 0 {
		t.Fatal("OnClose left the delegate attached")
	}
	st.onClose(nil)
	if socket.err != base.ERR_ABORTED {
		t.Fatal("a second close reached the detached delegate")
	}
}

func TestResponseStateTransitions(t *testing.T) {
	for _, tc := range []struct {
		name       string
		headers    []*common.HttpHeaderBlock
		wantStatus int
		wantState  responseState
		wantError  error
	}{
		{"missing status", []*common.HttpHeaderBlock{{}}, 0, readyForHeaders, base.ERR_HTTP2_PROTOCOL_ERROR},
		{"invalid status", []*common.HttpHeaderBlock{statusBlock("200 status")}, 0, readyForHeaders, base.ERR_HTTP2_PROTOCOL_ERROR},
		{"overflow", []*common.HttpHeaderBlock{statusBlock("2147483648")}, 0, readyForHeaders, base.ERR_HTTP2_PROTOCOL_ERROR},
		{"early hints", []*common.HttpHeaderBlock{statusBlock("103")}, 0, readyForHeaders, base.ERR_HTTP2_PROTOCOL_ERROR},
		{"early hints with transfer encoding", []*common.HttpHeaderBlock{headerblock.New(common.Headers{{Name: ":status", Value: "103"}, {Name: "transfer-encoding", Value: "chunked"}})}, 0, readyForHeaders, base.ERR_HTTP2_PROTOCOL_ERROR},
		{"informational", []*common.HttpHeaderBlock{statusBlock("100"), statusBlock("102"), statusBlock("199"), statusBlock("200")}, 200, readyForDataOrTrailers, nil},
		{"switching protocols", []*common.HttpHeaderBlock{statusBlock("101")}, 101, readyForDataOrTrailers, nil},
		{"transfer encoding", []*common.HttpHeaderBlock{headerblock.New(common.Headers{{Name: ":status", Value: "200"}, {Name: "transfer-encoding", Value: "chunked"}})}, 0, readyForDataOrTrailers, base.ERR_HTTP2_PROTOCOL_ERROR},
		{"trailers", []*common.HttpHeaderBlock{statusBlock("200"), {}}, 200, trailersReceived, nil},
		{"headers after trailers", []*common.HttpHeaderBlock{statusBlock("200"), {}, {}}, 200, trailersReceived, base.ERR_HTTP2_PROTOCOL_ERROR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := writeTestSession(t, &shortFrameConn{}, 0)
			stream := newStream(s, spdy.DefaultPriority, s.streamInitialSendWindowSize, streamMaxRecvWindowSize)
			stream.streamID, stream.headersSent, stream.ioState = 1, true, stateOpen
			s.activeStreams[1] = stream
			for _, h := range tc.headers {
				stream.onHeadersReceived(h)
			}
			if stream.responseState != tc.wantState || stream.err != tc.wantError || stream.isClosed() != (tc.wantError != nil) {
				t.Fatalf("state %d/%d, err %v", stream.ioState, stream.responseState, stream.err)
			}
			if stream.response == nil {
				if tc.wantStatus != 0 {
					t.Fatalf("missing status %d", tc.wantStatus)
				}
			} else if it := stream.response.Find(":status"); it == nil || it.Value() != strconv.Itoa(tc.wantStatus) {
				t.Fatalf("status %+v, want %d", it, tc.wantStatus)
			}
			if tc.wantError != nil {
				rst, ok := s.writeQueue.dequeue()
				var f wire.Framer
				if !ok || rst.frameType != decoder.RstStream || !bytes.Equal(rst.frameProducer.ProduceBuffer().GetRemaining(), f.SerializeRstStream(wire.NewRstStreamIR(1, decoder.ProtocolError))) {
					t.Fatal("missing protocol error reset")
				}
			}
		})
	}
}

func TestResponseDuringRequestHeadersWrite(t *testing.T) {
	for _, tc := range []struct{ inFlight, fin bool }{{false, false}, {true, false}, {true, true}} {
		s := writeTestSession(t, &shortFrameConn{}, 10)
		stream := newStream(s, spdy.DefaultPriority, s.streamInitialSendWindowSize, streamMaxRecvWindowSize)
		stream.streamID = 1
		if tc.fin {
			stream.pendingSendStatus = noMoreDataToSend
		}
		stream.sendWindowSize = 10
		s.activeStreams[1] = stream
		if tc.inFlight {
			s.inFlightWriteStream = stream
			s.inFlightWriteFrameType = decoder.Headers
		}
		stream.onHeadersReceived(statusBlock("200"))
		if !tc.inFlight {
			if !stream.isClosed() || stream.err != base.ERR_HTTP2_PROTOCOL_ERROR {
				t.Fatal("response accepted before HEADERS")
			}
			continue
		}
		stream.onDataReceived(nil)
		if stream.ioState != stateHalfClosedRemote || stream.headersSent {
			t.Fatalf("early FIN: %d", stream.ioState)
		}
		stream.onFrameWriteComplete(decoder.Headers, 9)
		s.inFlightWriteStream = nil
		if !stream.headersSent || stream.err != nil {
			t.Fatalf("request completion: %v", stream.err)
		}
		if tc.fin {
			if !stream.isClosed() || !s.writeQueue.isEmpty() || len(s.activeStreams) != 0 {
				t.Fatal("preamble remained open")
			}
		} else {
			s.runNextTask()
			w, ok := s.writeQueue.dequeue()
			var f wire.Framer
			if !ok || w.frameType != decoder.Data || !bytes.Equal(w.frameProducer.ProduceBuffer().GetRemaining(), f.SerializeData(&wire.DataIR{StreamID: 1, Data: nil, Fin: true})) || !s.writeQueue.isEmpty() {
				t.Fatal("expected exactly one DATA FIN")
			}
		}
	}
}

func TestDataAfterTrailersRestoresConnectionWindow(t *testing.T) {
	s, server := pipeSession(t, nil)
	stream := openStream(t, s, server, 1)
	var f wire.Framer
	sendFrames(t, server, f.SerializeHeaders(wire.NewHeadersIR(1, statusBlock("200"))),
		f.SerializeHeaders(wire.NewHeadersIR(1, headerblock.New(common.Headers{{Name: "x", Value: "a"}}))),
		f.SerializeData(wire.NewDataIR(1, []byte("extra"))))
	checkPaddedReset(t, server, 1, decoder.ProtocolError)
	readResponse(t, stream, 200)
	if b, err := io.ReadAll(stream); err != nil || len(b) != 0 {
		t.Fatalf("unexpected data %q, %v", b, err)
	}
	var leaked bool
	s.call(func() { leaked = s.sessionRecvWindowSize != sessionMaxRecvWindowSize || len(s.activeStreams) != 0 })
	if leaked {
		t.Fatal("leaked connection credit or stream")
	}
}

func TestRstAfterRemoteEndStream(t *testing.T) {
	for _, tc := range []struct {
		status    string
		code      decoder.ErrorCode
		wantError error
	}{
		{"200", decoder.NoError, nil},
		{"200", decoder.Cancel, base.ERR_HTTP2_PROTOCOL_ERROR},
		{"299", decoder.StreamClosed, base.ERR_HTTP2_PROTOCOL_ERROR},
		{"300", decoder.Cancel, nil},
		{"407", decoder.StreamClosed, nil},
		{"407", decoder.RefusedStream, base.ERR_HTTP2_SERVER_REFUSED_STREAM},
	} {
		s := writeTestSession(t, &shortFrameConn{}, 0)
		stream := newStream(s, spdy.DefaultPriority, s.streamInitialSendWindowSize, streamMaxRecvWindowSize)
		stream.streamID, stream.headersSent, stream.ioState = 1, true, stateOpen
		s.activeStreams[1] = stream
		stream.onHeadersReceived(statusBlock(tc.status))
		response, err := (&testStream{Stream: stream}).ReadResponse(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		// The proxy owns the published block. A late RST_STREAM still
		// needs the status retained by SpdyStream.
		response.Clear()
		stream.onDataReceived(nil)
		var f wire.Framer
		s.readTestFrames(f.SerializeRstStream(wire.NewRstStreamIR(1, tc.code)))
		s.runPostedTasks()
		if !stream.isClosed() || stream.err != tc.wantError || len(s.activeStreams) != 0 || !s.writeQueue.isEmpty() {
			t.Fatalf("status=%s reset=%d: state %d, err %v", tc.status, tc.code, stream.ioState, stream.err)
		}
	}
}

func TestEndStreamWaitsForPendingData(t *testing.T) {
	var framer wire.Framer
	s, server := pipeSession(t, framer.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.InitialWindowSize: 1}}))
	opened := startOpen(context.Background(), s, connectRequest)
	frame(t, server)
	stream := expectOpen(t, opened)
	sendFrames(t, server, framer.SerializeHeaders(wire.NewHeadersIR(1, statusBlock("200"))))
	readResponse(t, stream, 200)
	written := startWrite(stream, []byte("abc"))
	checkFrame(t, server, "00000100000000000161")
	sendFrames(t, server, framer.SerializeData(&wire.DataIR{StreamID: 1, Data: nil, Fin: true}), framer.SerializeWindowUpdate(wire.NewWindowUpdateIR(1, int32(3))))
	checkFrame(t, server, "0000020000000000016263")
	expectWrite(t, written, 3, nil)
	checkFrame(t, server, "000000000100000001")
	if err := stream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
}

func TestCloseBeforePostedWriteCallback(t *testing.T) {
	// The Go socket reports the last payload byte and a terminal error
	// together. OnDataSent posts RunWriteCallback, then OnClose consumes
	// the still-pending callback before the write loop can dispatch it.
	payload := []byte("data")
	conn := &shortFrameConn{failAt: wire.DataFrameMinimumSize + len(payload)}
	s := writeTestSession(t, conn, 100)
	st := newStream(s, spdy.DefaultPriority, 100, streamMaxRecvWindowSize)
	st.streamID, st.headersSent, st.ioState = 1, true, stateOpen
	s.activeStreams[1] = st
	runner := testutil.NewTaskRunner()
	defer runner.Close()
	s.runner = runner
	expectWrite(t, startWrite(&testStream{Stream: st}, payload), len(payload), base.ERR_CONNECTION_CLOSED)
	if s.Err() != io.ErrUnexpectedEOF {
		t.Fatal("lost underlying socket error", s.Err())
	}
}

func TestWriteCallbackPostsEndStreamAfterCompletion(t *testing.T) {
	s := writeTestSession(t, &shortFrameConn{}, 100)
	st := newStream(s, spdy.DefaultPriority, 100, streamMaxRecvWindowSize)
	st.streamID, st.headersSent, st.ioState = 1, true, stateHalfClosedRemote
	s.activeStreams[1] = st
	st.endStreamState = endStreamReceived
	if _, err := st.WriteAsync([]byte("data"), func(int, error) {}); err != base.ERR_IO_PENDING {
		t.Fatal(err)
	}
	s.manual().tasks = s.manual().tasks[1:]
	w, ok := s.writeQueue.dequeue()
	if !ok {
		t.Fatal("missing data write")
	}
	buffer := w.frameProducer.ProduceBuffer()
	size := buffer.GetRemainingSize()
	buffer.Consume(size)
	st.onFrameWriteComplete(decoder.Data, size)
	// A task posted by OnDataReceived can reach MaybeSendEndStream
	// after the stream released its payload but before RunWriteCallback.
	st.maybeSendEndStream()
	if len(s.manual().tasks) != 1 || st.writeCallback == nil || !s.writeQueue.isEmpty() {
		t.Fatal("write callback ran inside OnFrameWriteComplete")
	}
	s.runPostedTasks()
	if len(s.manual().tasks) != 0 || st.endStreamState != endStreamSent {
		t.Fatal("END_STREAM not posted by RunWriteCallback")
	}
	w, ok = s.writeQueue.dequeue()
	if !ok || w.frameType != decoder.Data || w.stream != st || !s.writeQueue.isEmpty() {
		t.Fatal("wrong pending FIN")
	}
	buffer = w.frameProducer.ProduceBuffer()
	if buffer.GetRemainingSize() != wire.DataFrameMinimumSize || buffer.GetRemaining()[4] != decoder.FlagEndStream || binary.BigEndian.Uint32(buffer.GetRemaining()[5:]) != 1 {
		t.Fatal("expected empty DATA with FIN on stream 1")
	}
	buffer.Consume(buffer.GetRemainingSize())
	st.onFrameWriteComplete(decoder.Data, wire.DataFrameMinimumSize)
	if !st.isClosed() || st.streamID != 0 || st.ID() != 0 || len(s.manual().tasks) != 0 {
		t.Fatal("closed stream retained its protocol ID or callback")
	}
}
