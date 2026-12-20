package http2

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

type writeResult struct {
	n   int
	err error
}

func startWrite(st testutil.Stream, b []byte) <-chan writeResult {
	result := make(chan writeResult, 1)
	go func() { n, err := st.Write(b); result <- writeResult{n, err} }()
	return result
}
func expectWrite(t *testing.T, c <-chan writeResult, n int, err error) {
	t.Helper()
	select {
	case result := <-c:
		if result.n != n || !errors.Is(result.err, err) {
			t.Fatalf("write %d %v, want %d %v", result.n, result.err, n, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("write blocked")
	}
}
func TestFlowControlAndDeadlines(t *testing.T) {
	var f wire.Framer
	s, server := pipeSession(t, f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.InitialWindowSize: 3}}))
	st := openStream(t, s, server, 1)
	sendFrames(t, server, f.SerializeUnknown(wire.NewUnknownIR(1, decoder.Headers, 4, []byte{0x88})))
	readResponse(t, st, 200)
	st.SetWriteDeadline(time.Now().Add(80 * time.Millisecond))
	sent := startWrite(st, []byte("123456789"))
	checkFrame(t, server, "000003000000000001313233")
	expectWrite(t, sent, 3, os.ErrDeadlineExceeded)
	st.SetWriteDeadline(time.Time{})
	sent = startWrite(st, []byte("456789"))
	sendFrames(t, server, f.SerializeWindowUpdate(wire.NewWindowUpdateIR(1, int32(2))))
	checkFrame(t, server, "0000020000000000013435")
	sendFrames(t, server, f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.InitialWindowSize: 7}}))
	checkFrame(t, server, "000000040100000000")
	checkFrame(t, server, "00000400000000000136373839")
	expectWrite(t, sent, 6, nil)
	st.SetReadDeadline(time.Now().Add(time.Hour))
	read := make(chan error, 1)
	go func() { _, e := st.Read(make([]byte, 2)); read <- e }()
	st.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	select {
	case e := <-read:
		if !errors.Is(e, os.ErrDeadlineExceeded) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("read deadline ignored")
	}
	st.SetDeadline(time.Time{})
	s.mu.Lock()
	s.lastRecvWindowUpdate = chromium.TimeTicksNow().Add(-6 * time.Second)
	st.(*Stream).lastRecvWindowUpdate = s.lastRecvWindowUpdate
	s.mu.Unlock()
	sendFrames(t, server, f.SerializeData(wire.NewDataIR(1, []byte("ok"))))
	if _, err := io.ReadFull(st, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	checkFrame(t, server, "00000408000000000000000002")
	checkFrame(t, server, "00000408000000000100000002")
	sendFrames(t, server, f.SerializeWindowUpdate(wire.NewWindowUpdateIR(1, int32(1))))
	fin := make(chan error, 1)
	go func() { fin <- st.CloseWrite() }()
	checkFrame(t, server, "000000000100000001")
	if err := <-fin; err != nil {
		t.Fatal(err)
	}
	sendFrames(t, server, f.SerializeData(&wire.DataIR{StreamID: 1, Data: []byte("ok"), Fin: true}))
	data, err := io.ReadAll(st)
	if err != nil || string(data) != "ok" {
		t.Fatalf("after CloseWrite %s %v", data, err)
	}
}

func TestWriteDeadlineDuringFlush(t *testing.T) {
	s, server := pipeSession(t, nil)
	st := openStream(t, s, server, 1)
	st.SetWriteDeadline(time.Now().Add(80 * time.Millisecond))
	input := bytes.Repeat([]byte("x"), maxFrameChunkSize+10)
	writing := startWrite(st, input)
	var header [9]byte
	if _, err := io.ReadFull(server, header[:]); err != nil {
		t.Fatal(err)
	}
	expectWrite(t, writing, maxFrameChunkSize, os.ErrDeadlineExceeded)
	for i := range input {
		input[i] = 'y'
	}
	st.SetWriteDeadline(time.Time{})
	more := startWrite(st, input[maxFrameChunkSize:])
	data := make([]byte, maxFrameChunkSize)
	if _, err := io.ReadFull(server, data); err != nil || !bytes.Equal(data, bytes.Repeat([]byte("x"), len(data))) {
		t.Fatal("timed-out write reused caller memory")
	}
	checkFrame(t, server, "00000a00000000000179797979797979797979")
	expectWrite(t, more, 10, nil)
}

func TestQueuedWriteTimeoutAndCancel(t *testing.T) {
	s, server := pipeSession(t, nil)
	a := openStream(t, s, server, 1)
	b := openStream(t, s, server, 3)
	sent := startWrite(a, []byte("one"))
	var h [9]byte
	if _, err := io.ReadFull(server, h[:]); err != nil {
		t.Fatal(err)
	}
	b.SetWriteDeadline(time.Now().Add(25 * time.Millisecond))
	expectWrite(t, startWrite(b, []byte("second")), 0, os.ErrDeadlineExceeded)
	s.mu.Lock()
	remaining := s.sessionSendWindowSize
	bwindow := b.(*Stream).sendWindowSize
	s.mu.Unlock()
	if remaining != 65535-3 || bwindow != 65535 {
		t.Fatalf("window rollback %d %d", remaining, bwindow)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := testutil.OpenRequest(ctx, s, connectRequest); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	var data [3]byte
	if _, err := io.ReadFull(server, data[:]); err != nil {
		t.Fatal(err)
	}
	expectWrite(t, sent, 3, nil)
	c := openStream(t, s, server, 5)
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if _, err := c.ReadResponse(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	checkPaddedReset(t, server, 5, decoder.Cancel)
	b.Close()
	checkPaddedReset(t, server, 3, decoder.Cancel)
}

func TestMultiplexedEcho(t *testing.T) {
	var f wire.Framer
	const streams = 12
	const size = 240000
	s, server := pipeSession(t, nil)
	all := make([]testutil.Stream, streams)
	for i := range all {
		id := uint32(i*2 + 1)
		st := openStream(t, s, server, id)
		sendFrames(t, server, f.SerializeUnknown(wire.NewUnknownIR(id, decoder.Headers, 4, []byte{0x88})))
		readResponse(t, st, 200)
		st.SetDeadline(time.Now().Add(4 * time.Second))
		all[i] = st
	}
	results := make(chan error, 2*streams)
	for i, st := range all {
		input := bytes.Repeat([]byte{byte(i + 1)}, size)
		go func(st testutil.Stream, b []byte) {
			n, err := st.Write(b)
			if n != len(b) && err == nil {
				err = io.ErrShortWrite
			}
			if err == nil {
				err = st.CloseWrite()
			}
			results <- err
		}(st, input)
		go func(st testutil.Stream, b []byte) {
			data, err := io.ReadAll(st)
			if !bytes.Equal(data, b) && err == nil {
				err = errors.New("echo mismatch")
			}
			results <- err
		}(st, input)
	}
	for finished := 0; finished < streams; {
		b := frame(t, server)
		if b[3] == 8 {
			continue
		}
		if b[3] != 0 || len(b) > 16*1024 {
			t.Fatalf("unexpected frame %x", b[:9])
		}
		id := binary.BigEndian.Uint32(b[5:])
		if delta := uint32(len(b) - 9); delta != 0 {
			sendFrames(t, server, f.SerializeWindowUpdate(wire.NewWindowUpdateIR(0, int32(delta))), f.SerializeWindowUpdate(wire.NewWindowUpdateIR(id, int32(delta))))
		}
		sendFrames(t, server, b)
		if b[4]&1 != 0 {
			finished++
		}
	}
	for i := 0; i < streams*2; i++ {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if !s.CanOpenStream() {
		t.Fatal(s.Err())
	}
}

func TestSessionAndStreamErrors(t *testing.T) {
	var f wire.Framer
	for _, test := range []struct {
		name  string
		frame []byte
		net   base.NetError
		wire  decoder.ErrorCode
	}{
		{"invalid_data_flags", f.SerializeUnknown(wire.NewUnknownIR(1, decoder.Data, 0x10, nil)), base.ERR_HTTP2_PROTOCOL_ERROR, decoder.ProtocolError},
		{"compression", f.SerializeUnknown(wire.NewUnknownIR(1, decoder.Headers, 4, []byte{0xff})), base.ERR_HTTP2_COMPRESSION_ERROR, decoder.CompressionError},
		{"bad_length", f.SerializeUnknown(wire.NewUnknownIR(0, decoder.Ping, 0, nil)), base.ERR_HTTP2_FRAME_SIZE_ERROR, decoder.FrameSizeError},
		{"bad_delta", f.SerializeWindowUpdate(wire.NewWindowUpdateIR(0, int32(0))), base.ERR_HTTP2_PROTOCOL_ERROR, decoder.ProtocolError},
		{"bad_unknown_stream", f.SerializeUnknown(wire.NewUnknownIR(4, decoder.FrameType(88), 0, nil)), base.ERR_HTTP2_PROTOCOL_ERROR, decoder.ProtocolError},
		{"push", f.SerializeUnknown(wire.NewUnknownIR(1, decoder.PushPromise, 4, []byte{0, 0, 0, 2, 0x88})), base.ERR_HTTP2_PROTOCOL_ERROR, decoder.ProtocolError},
		{"unexpected_ping_ack", f.SerializePing(&wire.PingIR{ID: 1, IsAck: true}), base.ERR_HTTP2_PROTOCOL_ERROR, decoder.ProtocolError},
		{"window_overflow", f.SerializeWindowUpdate(wire.NewWindowUpdateIR(0, int32(decoder.MaximumWindowSize))), base.ERR_HTTP2_PROTOCOL_ERROR, decoder.ProtocolError},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, server := pipeSession(t, nil)
			st := openStream(t, s, server, 1)
			sendFrames(t, server, test.frame)
			b := frame(t, server)
			if len(b) < 17 || b[3] != 7 || binary.BigEndian.Uint32(b[13:]) != uint32(test.wire) {
				t.Fatalf("goaway %x", b)
			}
			if _, err := st.ReadResponse(context.Background()); err != test.net {
				t.Fatal(err)
			}
			if s.Err() != test.net || s.CanOpenStream() {
				t.Fatal(s.Err())
			}
		})
	}
	s, server := pipeSession(t, nil)
	a := openStream(t, s, server, 1)
	b := openStream(t, s, server, 3)
	sendFrames(t, server, f.SerializeWindowUpdate(wire.NewWindowUpdateIR(1, int32(0))), f.SerializeRstStream(wire.NewRstStreamIR(3, decoder.RefusedStream)))
	checkPaddedReset(t, server, 1, decoder.FlowControlError)
	if _, err := a.ReadResponse(context.Background()); err != base.ERR_HTTP2_FLOW_CONTROL_ERROR {
		t.Fatal(err)
	}
	if _, err := b.ReadResponse(context.Background()); err != base.ERR_HTTP2_SERVER_REFUSED_STREAM {
		t.Fatal(err)
	}
	if !s.CanOpenStream() {
		t.Fatal(s.Err())
	}
}

func TestALPSAndConcurrentLimit(t *testing.T) {
	var f wire.Framer
	c, peer := net.Pipe()
	if _, err := createTestSession(t, SessionKey{}, &testutil.SSLClientSocket{Conn: c, ALPS: f.SerializeSettings(&wire.SettingsIR{IsAck: true})}, serverproperties.NewServerProperties()); err != base.ERR_HTTP2_PROTOCOL_ERROR {
		t.Fatal(err)
	}
	peer.Close()
	alps := f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.MaxConcurrentStreams: 1}})
	alps = append(alps, f.SerializeUnknown(wire.NewUnknownIR(0, wire.AcceptCH, 0, []byte("\x00\x0dhttps://a.com\x00\x01v")))...)
	s, server := pipeSession(t, alps)
	if s.GetAcceptCHViaALPS(url.CheckedHTTPSOrigin("a.com", 443)) != "v" {
		t.Fatal("missing ACCEPT_CH")
	}
	a := openStream(t, s, server, 1)
	if !s.CanOpenStream() {
		t.Fatal("saturated session is queueable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
	defer cancel()
	if _, err := testutil.OpenRequest(ctx, s, connectRequest); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	queued := make(chan struct{})
	req := connectRequest
	req.OnQueued = func() { close(queued) }
	pending := startOpen(context.Background(), s, req)
	select {
	case <-queued:
	case <-time.After(time.Second):
		t.Fatal("missing notification while stream limit is reached")
	}
	sendFrames(t, server, f.SerializeRstStream(wire.NewRstStreamIR(1, decoder.NoError)))
	if _, err := a.ReadResponse(context.Background()); err != base.ERR_HTTP2_PROTOCOL_ERROR {
		t.Fatal(err)
	}
	b := frame(t, server)
	if binary.BigEndian.Uint32(b[5:]) != 3 {
		t.Fatalf("stream ids %x", b)
	}
	expectOpen(t, pending)
	sendFrames(t, server, f.SerializePing(wire.NewPingIR(7)))
	checkFrame(t, server, "0000080601000000000000000000000007")
	s.mu.Lock()
	s.lastReadTime = chromium.TimeTicksNow().Add(-20 * time.Second)
	s.maybeSendPrefacePing()
	s.mu.Unlock()
	checkFrame(t, server, "0000080600000000000000000000000001")
	sendFrames(t, server, f.SerializePing(&wire.PingIR{ID: 1, IsAck: true}))
}

func TestEstablishedResetDrainsQueuedBytes(t *testing.T) {
	var f wire.Framer
	s, server := pipeSession(t, f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.InitialWindowSize: 0}}))
	a := openStream(t, s, server, 1)
	b := openStream(t, s, server, 3)
	sendFrames(t, server, f.SerializeUnknown(wire.NewUnknownIR(1, decoder.Headers, 4, []byte{0x88})), f.SerializeUnknown(wire.NewUnknownIR(3, decoder.Headers, 4, []byte{0x88})))
	readResponse(t, a, 200)
	readResponse(t, b, 200)
	sent := startWrite(a, []byte("not sent"))
	deadline := time.Now().Add(time.Second)
	for {
		s.mu.Lock()
		blocked := a.(*Stream).sendStalledByFlowControl
		s.mu.Unlock()
		if blocked {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("write did not block")
		}
		time.Sleep(time.Millisecond)
	}
	// A stalled stream retains connection credit for queued DATA. Padding
	// and all DATA for a stream already closed are consumed immediately.
	sendFrames(t, server, f.SerializeData(paddedDataIR(1, []byte("pending"), false, 3)), f.SerializeRstStream(wire.NewRstStreamIR(1, decoder.Cancel)),
		f.SerializeData(wire.NewDataIR(1, []byte("discarded"))), f.SerializeData(wire.NewDataIR(3, []byte("live"))))
	expectWrite(t, sent, 0, base.ERR_CONNECTION_CLOSED)
	var reply [4]byte
	if _, err := io.ReadFull(b, reply[:]); err != nil || string(reply[:]) != "live" {
		t.Fatal(reply, err)
	}
	s.mu.Lock()
	remaining := s.sessionRecvWindowSize
	s.mu.Unlock()
	if remaining != sessionMaxRecvWindowSize-7 {
		t.Fatal(remaining)
	}
	data, err := io.ReadAll(a)
	if err != nil || string(data) != "pending" {
		t.Fatalf("drain queued %q: %v", data, err)
	}
	// OnClose completes an outstanding write with ERR_CONNECTION_CLOSED.
	// A new write observes STATE_CLOSED instead, before inspecting the reset.
	var code base.NetError
	if n, err := a.Write([]byte("late")); n != 0 || !errors.As(err, &code) || code != base.ERR_SOCKET_NOT_CONNECTED || !errors.Is(err, base.ERR_HTTP2_PROTOCOL_ERROR) {
		t.Fatalf("write after reset: %d, %v", n, err)
	}
	s.mu.Lock()
	remaining = s.sessionRecvWindowSize
	s.mu.Unlock()
	if remaining != sessionMaxRecvWindowSize {
		t.Fatal(remaining)
	}
}

func TestCloseWriteDeadlineReturnsUnsentFIN(t *testing.T) {
	var f wire.Framer
	s, server := pipeSession(t, f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.InitialWindowSize: 0}}))
	st := openStream(t, s, server, 1)
	st.SetWriteDeadline(time.Now().Add(15 * time.Millisecond))
	if err := st.CloseWrite(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	st.SetWriteDeadline(time.Time{})
	sendFrames(t, server, f.SerializeWindowUpdate(wire.NewWindowUpdateIR(1, int32(7))))
	sent := startWrite(st, []byte("ok"))
	checkFrame(t, server, "0000020000000000016f6b")
	expectWrite(t, sent, 2, nil)
}

func TestPreamblePriorityAfterStreamAcquisition(t *testing.T) {
	var f wire.Framer
	s, server := pipeSession(t, f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.MaxConcurrentStreams: 1}}))
	a := openStream(t, s, server, 1)
	enqueue := func(priority spdy.Priority) <-chan openResult {
		t.Helper()
		ready := make(chan struct{})
		req := connectRequest
		req.Priority = priority
		req.OnQueued = func() { close(ready) }
		done := startOpen(context.Background(), s, req)
		select {
		case <-ready:
		case <-time.After(time.Second):
			t.Fatal("missing queue signal")
		}
		return done
	}
	first := enqueue(spdy.DefaultPriority)
	second := enqueue(spdy.Highest)
	a.Close()
	checkPaddedReset(t, server, 1, decoder.Cancel)
	b := frame(t, server)
	if b[13] != 146 {
		t.Fatalf("priority changed queue order: %x", b)
	}
	st := expectOpen(t, first)
	st.Close()
	checkPaddedReset(t, server, 3, decoder.Cancel)
	b = frame(t, server)
	if b[13] != 255 {
		t.Fatalf("new stream did not apply preamble priority: %x", b)
	}
	expectOpen(t, second)
}

func TestPeerSettingsTransitions(t *testing.T) {
	var f wire.Framer
	const ack = "000000040100000000"
	for _, tt := range []struct {
		name          string
		first, second wire.SettingsMap
		detail        string
	}{
		{"connect value", nil, wire.SettingsMap{wire.EnableConnectProtocol: 2}, "Invalid value for spdy::SETTINGS_ENABLE_CONNECT_PROTOCOL."},
		{"connect disabled", wire.SettingsMap{wire.EnableConnectProtocol: 1}, wire.SettingsMap{wire.EnableConnectProtocol: 0}, "Invalid value for spdy::SETTINGS_ENABLE_CONNECT_PROTOCOL."},
		{"priority value", nil, wire.SettingsMap{wire.DeprecateHTTP2Priorities: 2}, "Invalid value for spdy::SETTINGS_DEPRECATE_HTTP2_PRIORITIES."},
		{"priority update", wire.SettingsMap{wire.DeprecateHTTP2Priorities: 1}, wire.SettingsMap{wire.DeprecateHTTP2Priorities: 0}, "spdy::SETTINGS_DEPRECATE_HTTP2_PRIORITIES value changed after first SETTINGS frame."},
		{"late priority", wire.SettingsMap{}, wire.SettingsMap{wire.DeprecateHTTP2Priorities: 1}, "spdy::SETTINGS_DEPRECATE_HTTP2_PRIORITIES value changed after first SETTINGS frame."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s, server := pipeSession(t, nil)
			if tt.first != nil {
				sendFrames(t, server, f.SerializeSettings(&wire.SettingsIR{Values: tt.first}))
				checkFrame(t, server, ack)
			}
			st := openStream(t, s, server, 1)
			sendFrames(t, server, f.SerializeSettings(&wire.SettingsIR{Values: tt.second}))
			checkFrame(t, server, ack)
			got := frame(t, server)
			if !bytes.Equal(got, f.SerializeGoAway(wire.NewGoAwayIR(0, decoder.ProtocolError, tt.detail))) {
				t.Fatalf("GOAWAY %x", got)
			}
			if _, err := st.ReadResponse(context.Background()); err != base.ERR_HTTP2_PROTOCOL_ERROR {
				t.Fatal(err)
			}
		})
	}
	s, server := pipeSession(t, nil)
	st := openStream(t, s, server, 1)
	sendFrames(t, server, f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{
		decoder.MaxConcurrentStreams: ^uint32(0),
		decoder.InitialWindowSize:    1 << 31,
	}}))
	checkFrame(t, server, ack)
	s.mu.Lock()
	max, initial, active := s.maxConcurrentStreams, s.streamInitialSendWindowSize, st.(*Stream).sendWindowSize
	s.mu.Unlock()
	if max != 256 || initial != 65535 || active != 65535 {
		t.Fatalf("limits %d %d %d", max, initial, active)
	}
	// Raising the initial window may cause an overflow even when the
	// individual WINDOW_UPDATE and SETTINGS frames are both valid.
	sendFrames(t, server, f.SerializeWindowUpdate(wire.NewWindowUpdateIR(1, int32(decoder.MaximumWindowSize-65535))), f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.InitialWindowSize: 65536}}))
	checkFrame(t, server, ack)
	if got := frame(t, server); !bytes.Equal(got, f.SerializeGoAway(wire.NewGoAwayIR(0, decoder.FlowControlError, "New spdy::SETTINGS_INITIAL_WINDOW_SIZE value overflows flow control window of stream 1."))) {
		t.Fatalf("GOAWAY %x", got)
	}
	if _, err := st.ReadResponse(context.Background()); err != base.ERR_HTTP2_FLOW_CONTROL_ERROR {
		t.Fatal(err)
	}
}

func TestNegativeWindowAndNoResetPadding(t *testing.T) {
	var f wire.Framer
	s, server := pipeSession(t, nil)
	st := openStream(t, s, server, 1)
	// Leave 71 bytes at connection level. Naive omits padded DATA on a
	// reset when the connection lacks room for a maximum-sized prefix.
	data := bytes.Repeat([]byte{'a'}, 65535-71)
	write := startWrite(st, data)
	for remaining := len(data); remaining > 0; {
		got := frame(t, server)
		if got[3] != byte(decoder.Data) || len(got) == 9 {
			t.Fatalf("DATA %x", got[:9])
		}
		remaining -= len(got) - 9
	}
	expectWrite(t, write, len(data), nil)
	sendFrames(t, server, f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.InitialWindowSize: 0}}))
	checkFrame(t, server, "000000040100000000")
	s.mu.Lock()
	window := st.(*Stream).sendWindowSize
	s.mu.Unlock()
	if window != -len(data) {
		t.Fatal(window)
	}
	st.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
	expectWrite(t, startWrite(st, []byte("a")), 0, os.ErrDeadlineExceeded)
	st.SetWriteDeadline(time.Time{})
	sendFrames(t, server, f.SerializeWindowUpdate(wire.NewWindowUpdateIR(1, int32(uint32(len(data)+1)))))
	write = startWrite(st, []byte("b"))
	checkFrame(t, server, "00000100000000000162")
	expectWrite(t, write, 1, nil)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	checkFrame(t, server, "00000403000000000100000008")
}
