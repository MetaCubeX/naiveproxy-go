package quic

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

// Hold the underlying Write, not the packet scope. QuicStream can
// consume a whole frame synchronously while a flusher is attached.
func blockedWriterStream(t *testing.T, p *peer) (*Session, *testStream, *writeGate) {
	t.Helper()
	var gate *writeGate
	s := p.dialWith(t, func(c net.Conn) net.Conn {
		gate = &writeGate{Conn: c, release: make(chan struct{}), entered: make(chan struct{}, 1)}
		return gate
	})
	t.Cleanup(gate.resume)
	open := func() *testStream {
		stream, err := p.connect(s, 0)
		if err != nil {
			t.Fatal(err)
		}
		return stream.(*testStream)
	}
	st, other := open(), open()
	gate.paused.Store(true)
	s.call(func() {
		if err := other.WriteStreamData([]byte("hold"), false, func(int, error) {}); err != nil && err != base.ERR_IO_PENDING {
			t.Error(err)
		}
	})
	select {
	case <-gate.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("socket write did not start")
	}
	return s, st, gate
}

func TestHTTP3WriteOrBufferBody(t *testing.T) {
	p := startPeer(t, "accept")
	for _, size := range []int{65536, 65543} {
		s, st, gate := blockedWriterStream(t, p)
		payload := bytes.Repeat([]byte("x"), size)
		want := len(payload) + len(core.SerializeDataFrameHeader(uint64(size)))
		done := make(chan error, 1)
		s.call(func() {
			if rv := st.WriteStreamData(payload, false, func(_ int, err error) { done <- err }); rv != base.ERR_IO_PENDING {
				t.Errorf("WriteStreamData = %v", rv)
			}
			if got := st.BufferedDataBytes(); int(got) != want || len(done) != 0 {
				t.Errorf("buffered %d, want a complete DATA frame of %d bytes before OnCanWrite", got, want)
			}
		})
		gate.resume()
		select {
		case err := <-done:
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
	s, st, gate := blockedWriterStream(t, p)
	defer gate.resume()
	defer st.Close()
	// Hold a real writer pending while delivering GOAWAY at its ID.
	// Handle::OnError completes the caller, leaving the transport queue
	// intact and sending neither RESET_STREAM nor QPACK cancellation.
	var last uint64
	s.call(func() { last = uint64(s.QpackDecoderSendStream.NumBytesBuffered()) })
	payload := bytes.Repeat([]byte{'A'}, 128)
	want := uint64(len(payload) + len(core.SerializeDataFrameHeader(uint64(len(payload)))))
	result := make(chan error, 1)
	go func() { _, err := st.Write(payload); result <- err }()
	waitForStream(t, st, func(*core.SpdyStream) bool { return st.BufferedDataBytes() == want })
	s.call(func() {
		s.OnHttp3GoAway(uint64(st.ID()))
		if !s.IsConnected() {
			t.Error("invalid GOAWAY")
		}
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
	s.call(func() { buffered = st.BufferedDataBytes() })
	if buffered != want {
		t.Fatalf("transport DATA dropped at GOAWAY: %d, want %d", buffered, want)
	}
	var got uint64
	s.call(func() { got = uint64(s.QpackDecoderSendStream.NumBytesBuffered()) })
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
					waitForStream(t, monitor, func(*core.SpdyStream) bool {
						return target.SpdyStream.BlockedOnDecodingHeaders()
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
			s.call(func() {
				readOnly = target.ReadSideClosed() && !target.WriteSideClosed() && target.SpdyStream.TrailersDecompressed()
			})
			if !readOnly {
				t.Fatal("detaching the handle closed the transport write side")
			}
			command('S')
			waitForStream(t, monitor, func(*core.SpdyStream) bool {
				return target.WriteSideClosed() && !s.hasActiveStream(target.ID())
			})
		})
	}
}

func TestHTTP3DoneReleasesDecoderViews(t *testing.T) {
	p := startPeer(t, "accept")
	udp, err := p.openSocket(p.ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Hold the HTTP/3 close callback until the datagram worker has
	// stopped. A failed assertion must still let the pool drain.
	pool := testSessionPool(t)
	s := p.createSession(t, pool, udp, false)
	conn := s.SpdySession.Session
	t.Cleanup(func() { _ = s.Close() })
	conn.StartReading()
	if err := s.cryptoConnectAndWait(p.ctx); err != nil {
		t.Fatal(err)
	}
	s.call(func() { err = pool.activateSession(s.sessionAliasKey, s) })
	if err != nil {
		t.Fatal(err)
	}

	blocked, err := testutil.OpenRequest(p.ctx, s, p.request("blocked-reset"))
	if err != nil {
		t.Fatal(err)
	}
	waitForStream(t, blocked, (*core.SpdyStream).BlockedOnDecodingHeaders)
	resp, err := testutil.RoundTrip(p.ctx, s, p.request("reset-unread-data"))
	if err != nil {
		t.Fatal(err)
	}
	waitForStream(t, resp.Body, (*core.SpdyStream).HasBytesToRead)

	resume := deferCloseNotification(pool, s)
	defer resume()
	// The socket has closed, but the pool still owns the HTTP/3
	// session until its posted notification runs.
	pool.Runner.Call(func() {
		if s.sessionPool != pool || s.Decoder == nil || s.Encoder == nil {
			t.Error("HTTP/3 session destroyed before the close notification")
		}
	})
	resume()
	pool.Runner.Call(func() {
		if s.sessionPool != nil || s.Decoder != nil || s.Encoder != nil {
			t.Error("HTTP/3 session survived removal from the pool")
		}
	})

	active := s.activeStreamCount()
	decoding := blocked.(*testStream).SpdyStream.BlockedOnDecodingHeaders()
	unread := resp.Body.(*testStream).SpdyStream.HasBytesToRead()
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
		flush = s.ScopedPacketFlusher()
		if rv := st.WriteStreamData(make([]byte, 65537), false, func(int, error) { t.Error("callback after disconnect") }); rv != base.ERR_IO_PENDING {
			t.Errorf("WriteStreamData %v", rv)
		}
	})
	_ = st.Close()
	var got uint64
	s.call(func() { flush(); got = st.BufferedDataBytes() })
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
