package http3

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/quic"
	qh "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/http"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

func TestHTTP3WriteOrBufferBody(t *testing.T) {
	p := startPeer(t, "accept")
	s := p.dial(t)
	for _, size := range []int{65536, 65543} {
		body, err := p.connect(s, 0)
		if err != nil {
			t.Fatal(err)
		}
		st := body.(*testStream)
		payload := bytes.Repeat([]byte("x"), size)
		want := len(payload) + len(qh.SerializeDataFrameHeader(uint64(size)))
		done := make(chan error, 1)
		s.call(func() {
			flush := s.conn.ScopedPacketFlusher()
			defer flush()
			if rv := st.WriteStreamData(payload, false, func(err error) { done <- err }); rv != base.ERR_IO_PENDING {
				t.Errorf("WriteStreamData = %v", rv)
			}
			if got := st.raw.BufferedDataBytes(); int(got) != want || len(done) != 0 {
				t.Errorf("buffered %d, want a complete DATA frame of %d bytes before OnCanWrite", got, want)
			}
		})
		select {
		case err = <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("write completion missing")
		}
		if n, err := st.Write([]byte("next")); n != 4 || err != nil {
			t.Fatal(n, err)
		}
		if err := st.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(st); err != nil || !bytes.Equal(got, append(payload, "next"...)) {
			t.Fatalf("received %d bytes: %v", len(got), err)
		}
		_ = st.Close()
	}
}

func TestHTTP3GoAwayDetachesPendingWrite(t *testing.T) {
	p := startPeer(t, "accept")
	s := p.dial(t)
	stream, err := p.connect(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	st := stream.(*testStream)
	defer st.Close()
	// Hold a real writer pending while delivering GOAWAY at its ID.
	// Handle::OnError completes the caller, leaving the transport queue
	// intact and sending neither RESET_STREAM nor QPACK cancellation.
	var flush func()
	s.call(func() { flush = s.conn.ScopedPacketFlusher() })
	defer s.call(flush)
	var last uint64
	s.call(func() { last = uint64(s.h3.QpackDecoderSendStream.NumBytesBuffered()) })
	payload := bytes.Repeat([]byte{'A'}, 128)
	want := uint64(len(payload) + len(qh.SerializeDataFrameHeader(uint64(len(payload)))))
	result := make(chan error, 1)
	go func() { _, err := st.Write(payload); result <- err }()
	waitForStream(t, st, func(*qh.SpdyStream) bool { return st.raw.BufferedDataBytes() == want })
	s.call(func() {
		if !s.h3.OnHttp3GoAway(st.ID()) {
			t.Error("invalid GOAWAY")
		}
		s.finishCallbacks()
	})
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
	var buffered uint64
	s.call(func() { buffered = st.raw.BufferedDataBytes() })
	if buffered != want {
		t.Fatalf("transport DATA dropped at GOAWAY: %d, want %d", buffered, want)
	}
	var got uint64
	s.call(func() { got = uint64(s.h3.QpackDecoderSendStream.NumBytesBuffered()) })
	if got != last {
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
			open := func(op string) *testStream {
				t.Helper()
				response, err := testutil.RoundTrip(p.ctx, s, p.request(op))
				if err != nil {
					t.Fatal(err)
				}
				st := response.Body.(*testStream)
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
					if n, err := target.Read(make([]byte, 1)); n != 0 || !errors.Is(err, base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED) {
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
			var readOnly bool
			s.call(func() { readOnly = target.readEOF && !target.streamClosed && target.h3.TrailersDecompressed() })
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
	pool := testSessionPool(t)
	conn, err := pool.NewClientSession(udp, quic.SessionKey{}, false, p.client.ForServer("proxy.example", p.port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.closeTestTransport(conn) })
	s := newClientSession(conn, nil, quic.SessionAliasKey{}, cryptoClientConfigHandle{})
	s.runner = pool.Runner
	if err := s.initialize(); err != nil {
		t.Fatal(err)
	}
	conn.StartReading()
	if err := s.cryptoConnectAndWait(p.ctx); err != nil {
		t.Fatal(err)
	}
	s.call(func() { err = conn.Activate() })
	if err != nil {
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

	pool.closeTestTransport(conn)
	select {
	case <-s.Done():
		t.Error("HTTP/3 done with live body fragments and QPACK observer")
	default:
	}
	pool.Runner.PostTask(s.onConnectionClosed)
	select {
	case <-s.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("HTTP/3 cleanup blocked")
	}

	active := len(s.active)
	decoding := blocked.(*testStream).h3.BlockedOnDecodingHeaders()
	unread := resp.Body.(*testStream).h3.HasBytesToRead()
	if active != 0 || decoding || unread {
		t.Fatalf("active=%d blocked=%t unread=%t", active, decoding, unread)
	}
	if _, err = blocked.ReadResponse(p.ctx); !errors.Is(err, base.ERR_QUIC_PROTOCOL_ERROR) {
		t.Fatalf("blocked read: %v", err)
	}
	if n, err := resp.Body.Read(make([]byte, 10)); n != 0 || !errors.Is(err, base.ERR_QUIC_PROTOCOL_ERROR) {
		t.Fatalf("stale body: %d %v", n, err)
	}
}

func TestHTTP3CloseWhileDataBuffered(t *testing.T) {
	p := startPeer(t, "accept")
	s := p.dial(t)
	stream, err := p.connect(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	st := stream.(*testStream)
	var flush func()
	s.call(func() {
		flush = s.conn.ScopedPacketFlusher()
		if rv := st.WriteStreamData(make([]byte, 65537), false, func(error) { t.Error("callback after disconnect") }); rv != base.ERR_IO_PENDING {
			t.Errorf("WriteStreamData %v", rv)
		}
	})
	_ = st.Close()
	var got uint64
	s.call(func() { flush(); got = st.raw.BufferedDataBytes() })
	if got != 0 {
		t.Fatalf("retained %d bytes after reset", got)
	}
	good, err := p.connect(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = echo(good, []byte("survives reset during DATA")); err != nil {
		t.Fatal(err)
	}
}
