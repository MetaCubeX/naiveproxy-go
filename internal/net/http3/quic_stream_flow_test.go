package http3

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/quic"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	qh "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/http"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

func TestHTTP3WriteOrBufferBody(t *testing.T) {
	p := startPeer(t, "accept")
	s := p.dial(t)
	body, err := p.connect(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	st := body.(*Stream)
	defer st.Close()
	// Keep the packet writer outside this batch until both deadlines
	// expire. No scheduling assumption about the UDP writer is necessary.
	flush := s.conn.ScopedPacketFlusher()
	defer func() {
		if flush != nil {
			flush()
		}
	}()
	payload := bytes.Repeat([]byte("0123456789abcdef"), 4096)
	want := len(payload) + len(qh.SerializeDataFrameHeader(uint64(len(payload))))
	st.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	n, err := st.Write(payload)
	if n != len(payload) || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("first DATA admission %d: %v", n, err)
	}
	st.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	n, err = st.Write([]byte("next"))
	if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("write behind blocked batch %d: %v", n, err)
	}
	if got := st.raw.BufferedDataBytes(); int(got) != want {
		t.Fatalf("buffered %d, want header and body (%d)", got, want)
	}
	flush()
	flush = nil
	st.SetDeadline(time.Now().Add(8 * time.Second))
	if n, err = st.Write([]byte("next")); n != 4 || err != nil {
		t.Fatal(n, err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(st); err != nil || !bytes.Equal(got, append(payload, "next"...)) {
		t.Fatalf("received %d bytes: %v", len(got), err)
	}
}

func TestHTTP3WriteResumeCrossesFrameBoundary(t *testing.T) {
	p := startPeer(t, "accept")
	s := p.dial(t)
	body, err := p.connect(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	st := body.(*Stream)
	defer st.Close()
	const first = 64 * 1024
	payload := append(bytes.Repeat([]byte{'x'}, first), "1234567"...)
	flush := s.conn.ScopedPacketFlusher()
	st.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	n, err := st.Write(payload)
	flush()
	if n != first || !errors.Is(err, os.ErrDeadlineExceeded) || st.remaining != 7 || st.writeBufLen != 0 {
		t.Fatalf("partial DATA n=%d err=%v remaining=%d pending=%d", n, err, st.remaining, st.writeBufLen)
	}
	st.SetDeadline(time.Now().Add(8 * time.Second))
	if n, err = st.Write(payload[first : first+2]); err != nil || n != 2 || st.remaining != 5 {
		t.Fatalf("short retry n=%d err=%v remaining=%d", n, err, st.remaining)
	}
	want := append(payload, "next frame"...)
	retry := want[first+2:]
	if n, err = st.Write(retry); err != nil || n != len(retry) || st.remaining != 0 || st.writeBufLen != 0 {
		t.Fatalf("cross-frame retry n=%d err=%v remaining=%d pending=%d", n, err, st.remaining, st.writeBufLen)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(st); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("echo after retry %d of %d bytes: %v", len(got), len(want), err)
	}
}

func TestHTTP3GoAwayDetachesPendingWrite(t *testing.T) {
	p := startPeer(t, "accept")
	s := p.dial(t)
	stream, err := p.connect(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	st := stream.(*Stream)
	defer st.Close()
	// Hold a real writer pending while delivering GOAWAY at its ID.
	// Handle::OnError completes the caller, leaving the transport queue
	// intact and sending neither RESET_STREAM nor QPACK cancellation.
	flush := s.conn.ScopedPacketFlusher()
	defer flush()
	s.mu.Lock()
	sendDecoder := s.h3.QpackDecoderSendStream
	s.mu.Unlock()
	last := sendDecoder.NumBytesBuffered()
	payload := bytes.Repeat([]byte{'A'}, 128)
	want := uint64(len(payload) + len(qh.SerializeDataFrameHeader(uint64(len(payload)))))
	result := make(chan error, 1)
	go func() { _, err := st.Write(payload); result <- err }()
	waitForStream(t, st, func(*qh.SpdyStream) bool { return st.raw.BufferedDataBytes() == want })
	s.mu.Lock()
	id := st.ID()
	if !s.h3.OnHttp3GoAway(id) {
		s.mu.Unlock()
		t.Fatal("invalid GOAWAY")
	}
	s.finishCallbacks()
	select {
	case err := <-result:
		if !errors.Is(err, base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED) {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("GOAWAY did not detach pending write")
	}
	checkProxyState(t, st, false, false)
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if got := st.raw.BufferedDataBytes(); got != want {
		t.Fatalf("transport DATA dropped at GOAWAY: %d, want %d", got, want)
	}
	if got := sendDecoder.NumBytesBuffered(); got != last {
		t.Fatalf("unexpected QPACK cancellation: %d -> %d", last, got)
	}
}

func TestHTTP3GoAwayKeepsDecoder(t *testing.T) {
	// The original ARM64 client acknowledges a dynamic trailer even
	// after GOAWAY detached the handle. Stream 0 drives the peer and
	// carries back its capture of our QPACK decoder stream (ID 6).
	for _, order := range []string{"BG", "GB"} {
		t.Run(order, func(t *testing.T) {
			p := startPeer(t, "accept")
			s := p.dial(t)
			open := func(op string) *Stream {
				t.Helper()
				response, err := testutil.RoundTrip(p.ctx, s, p.request(op))
				if err != nil {
					t.Fatal(err)
				}
				st := response.Body.(*Stream)
				_ = st.SetDeadline(time.Now().Add(6 * time.Second))
				return st
			}
			monitor := open("goaway-monitor")
			target := open("goaway-target")
			command := func(op byte) {
				t.Helper()
				if _, err := monitor.Write([]byte{op}); err != nil {
					t.Fatal(err)
				}
			}
			expect := func(want ...byte) {
				t.Helper()
				got := make([]byte, len(want))
				if _, err := io.ReadFull(monitor, got); err != nil || !bytes.Equal(got, want) {
					t.Fatalf("decoder stream %x, want %x: %v", got, want, err)
				}
			}
			for _, op := range []byte(order) {
				command(op)
				switch op {
				case 'B':
					waitForStream(t, monitor, func(*qh.SpdyStream) bool {
						return target.h3.BlockedOnDecodingHeaders()
					})
				case 'G':
					if n, err := target.Read(make([]byte, 1)); n != 0 || err != io.EOF {
						t.Fatalf("GOAWAY read %d: %v", n, err)
					}
					checkProxyState(t, target, false, false)
					_ = target.Close()
				}
			}
			command('U')
			expect(0x03, 0x84) // decoder stream type, Section Acknowledgement
			command('R')
			expect(0x44) // Stream Cancellation on the subsequent RESET_STREAM
			s.mu.Lock()
			readOnly := target.readEOF && !target.streamClosed && target.h3.TrailersDecompressed()
			s.mu.Unlock()
			if !readOnly {
				t.Fatal("detaching the handle closed the transport write side")
			}
			command('S')
			waitForStream(t, monitor, func(*qh.SpdyStream) bool {
				return target.streamClosed && s.active[target.ID()] == nil
			})
		})
	}
}

func TestHTTP3ControlStreamConsumption(t *testing.T) {
	var s Session
	s.h3 = newTestSpdySession(quicMaxHeaderListSize)
	s.h3.ControlStreamVisitor = testControlVisitor{&s}
	settings := qh.SerializeSettingsFrame(qh.SettingsFrame{})
	origin := qh.SerializeOriginFrame(qh.OriginFrame{Origins: []string{"https://proxy.example"}})
	valid := append(settings, origin...)
	// ORIGIN pauses ProcessInput. It is followed by DATA, forbidden on
	// this stream, and an unread tail whose bytes must not be credited.
	data := append(valid, 0, 3, 'a', 'b', 'c')
	var credits []uint64
	input := testControlInput{region: data}
	input.markConsumed = func(n uint64) {
		if len(s.receivedOrigins) != 1 {
			t.Fatal("control stream credit returned before ORIGIN")
		}
		credits = append(credits, n)
	}
	stream := s.h3.ProcessReadUnidirectionalPendingStream(qh.ControlStream, &input)
	stream.OnDataAvailable()
	if s.h3.Err == nil || s.h3.Err.Code != qh.HTTPFrameUnexpectedOnControlStream {
		t.Fatalf("control stream error %+v", s.h3.Err)
	}
	if len(credits) != 2 || credits[0] != uint64(len(valid)) || credits[1] != 2 {
		t.Fatalf("credits %v, want [%d 2]", credits, len(valid))
	}
}

type testControlInput struct {
	region       []byte
	markConsumed func(uint64)
}

func (i *testControlInput) GetReadableRegion() []byte {
	return i.region
}

func (i *testControlInput) MarkConsumed(n uint64) {
	i.region = i.region[n:]
	i.markConsumed(n)
}

type testControlVisitor struct{ *Session }

func (testControlVisitor) OnApplicationState([]byte) {}

func TestHTTP3DoneReleasesDecoderViews(t *testing.T) {
	p := startPeer(t, "accept")
	udp, err := p.openSocket(p.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Drive onConnectionClosed explicitly. The packet loop must be free to
	// deliver any remaining DATA under s.mu until the transport has stopped.
	conn, err := (*core.QuicSessionPool)(nil).NewClientSession(udp, quic.SessionKey{}, false, p.client.ForServer("proxy.example", p.port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	s := newClientSession(conn, nil, quic.SessionAliasKey{}, cryptoClientConfigHandle{})
	if err := s.initialize(); err != nil {
		t.Fatal(err)
	}
	conn.StartReading()
	if err := conn.CryptoConnect(p.ctx); err != nil {
		t.Fatal(err)
	}
	if err := conn.Activate(); err != nil {
		t.Fatal(err)
	}

	blocked, err := testutil.OpenRequest(p.ctx, s, p.request("blocked-reset"))
	if err != nil {
		t.Fatal(err)
	}
	waitForStream(t, blocked, (*qh.SpdyStream).BlockedOnDecodingHeaders)
	resp, err := testutil.RoundTrip(p.ctx, s, p.request("reset-unread-data"))
	if err != nil {
		t.Fatal(err)
	}
	waitForStream(t, resp.Body, (*qh.SpdyStream).HasBytesToRead)

	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.Done():
		t.Error("HTTP/3 done with live body fragments and QPACK observer")
	default:
	}
	go s.onConnectionClosed()
	select {
	case <-s.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP/3 cleanup blocked")
	}

	s.mu.Lock()
	active := len(s.active)
	decoding := blocked.(*Stream).h3.BlockedOnDecodingHeaders()
	unread := resp.Body.(*Stream).h3.HasBytesToRead()
	s.mu.Unlock()
	if active != 0 || decoding || unread {
		t.Fatalf("active=%d blocked=%t unread=%t", active, decoding, unread)
	}
	if _, err = blocked.ReadResponse(p.ctx); !errors.Is(err, base.ERR_QUIC_PROTOCOL_ERROR) {
		t.Fatalf("blocked read: %v", err)
	}
	if n, err := resp.Body.Read(make([]byte, 10)); n != 0 || err != io.EOF {
		t.Fatalf("stale body: %d %v", n, err)
	}
}

func TestHTTP3IncompleteDataClose(t *testing.T) {
	p := startPeer(t, "accept")
	s := p.dial(t)
	stream, err := p.connect(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	st := stream.(*Stream)
	// The first chunk is buffered. Closing the write side cannot put
	// FIN in the middle of the DATA payload declared by the caller.
	flush := s.conn.ScopedPacketFlusher()
	st.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	n, writeErr := st.Write(make([]byte, 64*1024+1))
	err = st.CloseWrite()
	buffered := st.raw.BufferedDataBytes()
	flush()
	if n != 64*1024 || !errors.Is(writeErr, os.ErrDeadlineExceeded) {
		t.Fatalf("partial write %d: %v", n, writeErr)
	}
	if err != io.ErrUnexpectedEOF || buffered != 0 {
		t.Fatalf("incomplete DATA close %v, retained %d bytes", err, buffered)
	}
	_ = st.Close()
	good, err := p.connect(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = echo(good, []byte("survives incomplete DATA")); err != nil {
		t.Fatal(err)
	}
}
