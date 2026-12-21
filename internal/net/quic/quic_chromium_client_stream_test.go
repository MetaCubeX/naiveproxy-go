package quic

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func (s *Session) hasActiveStream(id uint64) bool {
	found := false
	s.PerformActionOnActiveStreams(func(st *core.Stream) bool {
		found = st.ID() == id
		return !found
	})
	return found
}

func (s *Session) activeStreamCount() (count int) {
	s.PerformActionOnActiveStreams(func(*core.Stream) bool { count++; return true })
	return count
}

// Header-only tests advance the same FIFO explicitly to inspect a
// stream both before and after its posted callbacks.
type manualRunner struct{ tasks []func() }

func (r *manualRunner) PostTask(task func()) bool {
	r.tasks = append(r.tasks, task)
	return true
}

func (s *Session) pendingTasks() int { return len(s.runner.(*manualRunner).tasks) }
func (s *Session) runPostedTasks() {
	r := s.runner.(*manualRunner)
	for len(r.tasks) > 0 {
		task := r.tasks[0]
		r.tasks[0] = nil
		r.tasks = r.tasks[1:]
		task()
	}
}

// Header-only fixtures keep an initialized transport for the handle's
// FIN and connection state, without starting a TLS handshake.
func newTestClientSession(t *testing.T, max uint64) *Session {
	t.Helper()
	pool := testSessionPool(t)
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	random, err := core.NewQuicheRandom(nil)
	if err != nil {
		t.Fatal(err)
	}
	// Keep transport alarms on an unstarted pump. This fixture steps the
	// stream callbacks by hand and can inspect a stream pending destruction.
	executor := chromium.NewSingleThreadTaskExecutor()
	c, err := core.NewConnection(a, "12345678", random, executor.TaskRunner())
	if err != nil {
		t.Fatal(err)
	}
	key := testSessionAliasKey(443)
	handle := pool.createCryptoConfigHandle(newQuicCryptoClientConfigKey(key.SessionKey))
	t.Cleanup(handle.release)
	s, err := newClientSession(c, a, pool, key, &pool.Config, false, cert.VerifyDisableNetworkFetches, handle, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.runner = &manualRunner{}
	t.Cleanup(func() { pool.closeTestTransport(c) })
	s.SetMaxInboundHeaderListSize(max)
	if err := s.Initialize(); err != nil {
		t.Fatal(err)
	}
	return s
}

func newTestClientStream(s *Session) *testStream {
	st := newStream(s, s.CreateOutgoingReliableStreamImpl())
	return &testStream{Stream: st, streamHandle: st.createHandle(), sessionHandle: s.createHandle(), closed: make(chan struct{})}
}

func TestCompletedPreambleHandle(t *testing.T) {
	s := newTestClientSession(t, 256<<10)
	// The first GET has finished, but the proxy still owns its handle.
	// A second GOAWAY may lower the boundary to that very stream ID.
	st := newTestClientStream(s)
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	checkStreamState(t, st, true, true)
	s.OnHttp3GoAway(4)
	if !s.IsConnected() || s.CanOpenStream() {
		t.Fatal("first GOAWAY")
	}
	checkStreamState(t, st, true, true)
	s.OnHttp3GoAway(0)
	if !s.IsConnected() {
		t.Fatal("second GOAWAY")
	}
	checkStreamState(t, st, false, false)

	s = newTestClientSession(t, 256<<10)
	st = newTestClientStream(s)
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}

	st.CloseReadSide()
	if !st.IsOpen() || !s.hasActiveStream(st.ID()) {
		t.Fatal("read side closed the stream before the buffered FIN was sent")
	}
	st.OnClose()
	checkStreamState(t, st, false, false)
	st = newTestClientStream(s)
	s.err = net.ErrClosed
	s.notifyAllStreamsOfError(s.err)
	checkStreamState(t, st, false, false)
}

func TestWriteStreamDataFin(t *testing.T) {
	s := newTestClientSession(t, quicMaxHeaderListSize)
	st := newTestClientStream(s)
	// No packet pump runs in this fixture. FIN is buffered but not yet sent.
	if rv := st.WriteStreamData([]byte("last"), true, func(error) { t.Error("unexpected completion") }); rv != base.ERR_IO_PENDING {
		t.Fatalf("write with FIN = %v", rv)
	}
	if !st.FinBuffered() || st.FinSent() || st.WriteSideClosed() {
		t.Fatal("expected a buffered FIN before packet creation")
	}
	if rv := st.WriteStreamData([]byte("late"), false, nil); rv != net.ErrClosed {
		t.Fatalf("write after FIN = %v", rv)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
}

func TestCloseWriteWhileBodyBuffered(t *testing.T) {
	s := newTestClientSession(t, quicMaxHeaderListSize)
	st := newTestClientStream(s)
	called := 0
	if err := st.WriteStreamData([]byte("body"), false, func(error) { called++ }); err != base.ERR_IO_PENDING {
		t.Fatalf("buffering data: %v", err)
	}
	size := st.BufferedDataBytes()
	for i := 0; i < 2; i++ {
		if err := st.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	}
	if !st.FinBuffered() || st.FinSent() || st.BufferedDataBytes() != size || called != 0 {
		t.Fatal("half-close changed outstanding data or completed an unsent write")
	}
	st.streamHandle.OnCanWrite()
	if called != 1 {
		t.Fatal("half-close replaced the pending body callback")
	}
}

func TestInvalidGoAwayDoesNotRetryRequests(t *testing.T) {
	s := newTestClientSession(t, quicMaxHeaderListSize)
	newTestClientStream(s)
	st := newTestClientStream(s)
	// A server-initiated stream is not a valid boundary. Stream 4 would
	// otherwise be marked retryable before the deferred connection close.
	s.ControlStreamVisitor.OnHttp3GoAway(1)
	if s.IsConnected() || st.handle == nil {
		t.Fatal("invalid GOAWAY was processed as a retry boundary")
	}
}

func TestReleaseStreamHandleWithoutReset(t *testing.T) {
	s := newTestClientSession(t, quicMaxHeaderListSize)
	st := newTestClientStream(s)
	h := st.streamHandle
	h.Close()
	if h.IsOpen() || st.handle != nil || !s.hasActiveStream(h.ID()) ||
		st.ReadSideClosed() || st.WriteSideClosed() {
		t.Fatal("releasing a handle reset the transport stream")
	}
	// The owner may attach another handle to a still-live stream.
	current := st.createHandle()
	h.Close()
	if !current.IsOpen() || st.handle != current {
		t.Fatal("releasing an old handle detached its replacement")
	}
}

func TestDetachedHandleState(t *testing.T) {
	s := newTestClientSession(t, quicMaxHeaderListSize)
	first, second := newTestClientStream(s), newTestClientStream(s)
	handle := second.streamHandle
	id, local, remote := second.ID(), second.LocalAddr(), second.RemoteAddr()
	s.OnHttp3GoAway(id)
	if id == first.ID() || !s.IsConnected() {
		t.Fatal("missing stream boundary")
	}
	if first.handle == nil || second.handle != nil || !first.IsOpen() || handle.IsOpen() || handle.ID() != id || second.LocalAddr() != local || second.RemoteAddr() != remote {
		t.Fatal("GOAWAY must preserve the detached handle's ID and addresses")
	}
	if _, err := handle.ReadBody(make([]byte, 1), nil); err != base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED {
		t.Fatal("detached read", err)
	}
	if err := handle.WriteStreamData([]byte("late"), false, nil); err != base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED {
		t.Fatal("detached write", err)
	}
	handle.Reset(core.StreamCancelled)
	handle.Close()
	if !s.hasActiveStream(id) || second.ReadSideClosed() || second.WriteSideClosed() {
		t.Fatal("GOAWAY discarded a live decoder")
	}
}

func TestProxyHandleCleanFin(t *testing.T) {
	// HandleIOComplete uses the state saved when a synchronous write
	// detached the handle. A buffered FIN is not a sent FIN.
	h := &streamHandle{err: base.ERR_QUIC_PROTOCOL_ERROR}
	h.finReceived = true
	if h.handleIOComplete(nil) != h.err {
		t.Fatal("missing local FIN")
	}
	h.finSent, h.finReceived = true, false
	if h.handleIOComplete(nil) != h.err {
		t.Fatal("missing peer FIN")
	}
	h.finReceived = true
	if h.handleIOComplete(nil) != nil {
		t.Fatal("both directions finished without an error")
	}
	h.streamError = core.StreamCancelled
	if h.handleIOComplete(nil) != h.err {
		t.Fatal("stream error after FIN")
	}
	h.streamError = core.StreamNoError
	h.connectionError = core.HTTPFrameError
	if h.handleIOComplete(nil) != h.err {
		t.Fatal("connection error after FIN")
	}
}

func TestDetachedHandleWrites(t *testing.T) {
	s := newTestClientSession(t, 256<<10)
	st := newTestClientStream(s)
	st.OnError(base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED)
	// WriteHeaders on a detached handle returns zero. The saved error
	// surfaces on the read, while a body writer sees it immediately.
	if err := st.streamHandle.WriteHeaders(new(common.HttpHeaderBlock), false); err != nil {
		t.Fatal(err)
	}
	if response, err := st.ReadInitialHeaders(nil); response != nil || err != st.err {
		t.Fatal(response, err)
	}
	if err := st.WriteStreamData([]byte("data"), false, nil); err != st.err {
		t.Fatal(err)
	}
}

func TestDetachedSocketDoesNotCloseDecoder(t *testing.T) {
	for _, action := range []string{"read", "close"} {
		t.Run(action, func(t *testing.T) {
			s := newTestClientSession(t, quicMaxHeaderListSize)
			st := newTestClientStream(s)
			if err := st.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			s.OnHttp3GoAway(0)
			// A transport reset can follow GOAWAY. The old proxy handle
			// must not run OnClose on the detached stream.

			if action == "read" {
				if n, err := st.ReadBody(make([]byte, 1), nil); n != 0 || err != st.err {
					t.Fatal(n, err)
				}
			} else if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			if !s.hasActiveStream(st.ID()) || st.WriteSideClosed() {
				t.Fatal("proxy access closed a detached stream")
			}
			st.CloseReadSide()
			if !s.hasActiveStream(st.ID()) || st.WriteSideClosed() {
				t.Fatal("read side closed the stream before the buffered FIN was sent")
			}
			st.Stream.Reset(core.StreamCancelled)
			if !st.WriteSideClosed() || s.activeStreamCount() != 0 {
				t.Fatal("decoder did not close on its own reset")
			}
		})
	}
}

func TestClosedStreamRetainsBlockedSectionUntilDestruction(t *testing.T) {
	s := newTestClientSession(t, quicMaxHeaderListSize)
	st := newTestClientStream(s)
	s.Decoder.EncoderStreamReceiver().Decode([]byte{0x3f, 0xe1, 0x1f})
	// The section depends on the first dynamic entry. FIN suppresses
	// cancellation, and Chromium's OnClose bypasses QuicSpdyStream::OnClose.
	headers := []byte{1, 4, 2, 0x80, 0xd9, 0x10}
	st.OnStreamFrame(core.NewStreamFrame(uint32(st.ID()), true, 0, headers))
	if err := s.SpdySession.Err(); err != nil || !st.BlockedOnDecodingHeaders() {
		t.Fatal("expected a blocked section at FIN", err)
	}
	st.streamHandle.Reset(core.StreamCancelled)
	if st.handle != nil || s.hasActiveStream(st.ID()) || !st.BlockedOnDecodingHeaders() {
		t.Fatal("closing the handle destroyed the blocked stream")
	}
	s.RequestClose(0, "end of test")
	if st.BlockedOnDecodingHeaders() {
		t.Fatal("destroyed stream retained a blocked section")
	}
}

func TestBodyCallbacksOnHandleDetach(t *testing.T) {
	s := newTestClientSession(t, quicMaxHeaderListSize)
	st := newTestClientStream(s)
	st.SpdyStream.OnHeadersDecoded(qpack.QuicHeaderList{Headers: common.Headers{{Name: ":status", Value: "200"}}}, false)
	if _, err := st.ReadInitialHeaders(nil); err != nil {
		t.Fatal(err)
	}
	// A notification can be spurious. It must neither complete the
	// callback nor reissue ReadBody, which treats a reset as EOF.
	buf := []byte{'x'}
	var calls int
	if _, rv := st.ReadBody(buf, func(n int, rv error) {
		if n != 0 || rv != base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED || st.readBodyBuffer != nil {
			t.Errorf("body completion = %d, %v", n, rv)
		}
		calls++
	}); rv != base.ERR_IO_PENDING {
		t.Fatal(rv)
	}
	st.onDataAvailable()
	s.runPostedTasks()
	if calls != 0 || buf[0] != 'x' {
		t.Fatal("spurious data notification completed the read")
	}
	st.OnError(base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED)
	s.runPostedTasks()
	if calls != 1 {
		t.Fatal("detaching the handle did not run the pending callback")
	}
	// The decoder remains alive for the mandatory QPACK acknowledgment.
	// Neither a decoded trailer nor DATA may post a new handle callback.
	st.SpdyStream.OnDataFramePayload([]byte("late"))
	st.OnBodyAvailable()
	st.SpdyStream.OnHeadersDecoded(qpack.QuicHeaderList{Headers: common.Headers{{Name: "x-tail", Value: "1"}}}, false)
	if !st.SpdyStream.TrailersDecompressed() || s.pendingTasks() != 0 {
		t.Fatal("late trailers should be decoded without a posted notification")
	}
	st.OnDataAvailable()
	s.runPostedTasks()
	if calls != 1 {
		t.Fatal("decoder reawakened a detached handle")
	}
}

func TestPostedStreamCallbacks(t *testing.T) {
	s := newTestClientSession(t, quicMaxHeaderListSize)
	var order string
	open := func(id uint64) *testStream {
		st := newTestClientStream(s)
		onHeaders := func(response *common.HttpHeaderBlock, rv error) {
			if id == 0 && rv == nil && response != nil {
				order += "headers "
			} else if id == 4 && rv == base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED {
				order += "close "
			} else {
				t.Errorf("stream %d: %v %v", id, response, rv)
			}
		}
		if _, err := st.ReadInitialHeaders(onHeaders); err != base.ERR_IO_PENDING {
			t.Fatal("unexpected synchronous response")
		}
		return st
	}
	accepted, rejected := open(0), open(4)
	buf := make([]byte, 4)
	if _, err := accepted.ReadBody(buf, func(n int, rv error) {
		if n != 4 || rv != nil || string(buf) != "body" {
			t.Errorf("body %d: %q %v", n, buf, rv)
		}
		order += "body"
	}); err != base.ERR_IO_PENDING {
		t.Fatal(err)
	}
	for _, st := range []*testStream{accepted, rejected} {
		st.SpdyStream.OnHeadersDecoded(qpack.QuicHeaderList{Headers: common.Headers{{Name: ":status", Value: "200"}}}, false)
		st.OnStreamFrame(core.NewStreamFrame(uint32(st.ID()), false, 0, []byte{0, 4, 'b', 'o', 'd', 'y'}))
		if err := s.SpdySession.Err(); err != nil {
			t.Fatal(err)
		}
	}
	rejected.OnError(base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED)
	// DeliverInitialHeaders posts the body notification after this marker.
	s.runner.PostTask(func() { order += "marker " })
	if order != "" || accepted.readHeadersCallback == nil || rejected.readHeadersCallback == nil {
		t.Fatal("read completed before dispatching posted callbacks")
	}
	s.runPostedTasks()
	if order != "headers close marker body" || !accepted.headersDelivered || rejected.headersDelivered {
		t.Fatalf("callback order %q", order)
	}
}

// Observe the HTTP/3 override while the transport handles actual frames.
type headerTransport struct {
	*Stream
	resets  []core.RstStreamErrorCode
	decoder []byte
}

func observeResets(st *testStream) *headerTransport {
	observer := &headerTransport{Stream: st.Stream}
	st.SetClientStream(observer)
	return observer
}

func (s *headerTransport) firstReset() core.RstStreamErrorCode {
	if len(s.resets) == 0 {
		return 0
	}
	return s.resets[0]
}
func (s *headerTransport) ResetWithError(code core.ResetStreamError) {
	s.resets = append(s.resets, code.InternalCode())
	s.Stream.ResetWithError(code)
}

func (*headerTransport) NumBytesBuffered() uint64 { return 0 }
func (s *headerTransport) WriteStreamData(data []byte) {
	s.decoder = append(s.decoder, data...)
}

func TestInitialHeaderResetOrder(t *testing.T) {
	// The ARM64 client sends one transport reset, but every ResetWithError
	// before FIN emits another QPACK cancellation. The size check precedes
	// the base stream's field check and Chromium's response validation.
	status := common.Header{Name: ":status", Value: "200"}
	invalid := common.Header{Name: "x", Value: "\n"}
	for _, tc := range []struct {
		name   string
		fields common.Headers
		tooBig bool
		fin    bool
		first  core.RstStreamErrorCode
		count  int
	}{
		{"size", common.Headers{status}, true, false, core.HeadersTooLarge, 1},
		{"size and status", nil, true, false, core.HeadersTooLarge, 2},
		{"size and value", common.Headers{status, invalid}, true, false, core.HeadersTooLarge, 2},
		{"value and status", common.Headers{invalid}, false, false, core.BadApplicationPayload, 2},
		{"size, value and status", common.Headers{invalid}, true, false, core.HeadersTooLarge, 3},
		{"size and status after FIN", nil, true, true, core.HeadersTooLarge, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestClientSession(t, quicMaxHeaderListSize)
			newTestClientStream(s) // The test vector uses stream 4.
			st := newTestClientStream(s)
			transport := observeResets(st)
			s.Decoder.SetQpackStreamSenderDelegate(transport)
			if tc.fin {
				// Receive the final offset before the header section.
				st.OnStreamFrame(core.NewStreamFrame(4, true, 1, nil))
				if err := s.SpdySession.Err(); err != nil {
					t.Fatal(err)
				}
			}
			st.SpdyStream.OnHeadersDecoded(qpack.QuicHeaderList{Headers: tc.fields}, tc.tooBig)
			if s.pendingTasks() != 1 || st.handle != nil || st.headersDelivered ||
				len(transport.resets) != tc.count || transport.resets[0] != tc.first {
				t.Fatalf("reset %#x, calls %x, notifications %d", transport.firstReset(), transport.resets, s.pendingTasks())
			}
			for _, code := range transport.resets[1:] {
				if code != core.BadApplicationPayload {
					t.Fatalf("later reset code %#x", code)
				}
			}
			// This fixture is still at Initial encryption. The established
			// transport case is covered by TestSequencerResetCancelsQpack.
			if len(transport.decoder) != 0 {
				t.Fatalf("decoder data before application keys: %x", transport.decoder)
			}
			s.Decoder.FlushDecoderStream()
			var want []byte
			if !tc.fin {
				// Stream Cancellation for stream 4, before the stream type prefix.
				want = bytes.Repeat([]byte{0x44}, tc.count)
			}
			if !bytes.Equal(transport.decoder, want) {
				t.Fatalf("decoder stream %x, want %x", transport.decoder, want)
			}
		})
	}
}

func TestInitialResponseHeaders(t *testing.T) {
	status := func(code string) common.Header { return common.Header{Name: ":status", Value: code} }
	field := func(k, v string) common.Header { return common.Header{Name: k, Value: v} }
	for _, tt := range []struct {
		name           string
		first          common.Headers
		reset, interim bool
		response       int
	}{
		{"missing", common.Headers{field("x", "200")}, true, false, 0},
		{"invalid", common.Headers{status("ok")}, true, false, 0},
		{"duplicate", common.Headers{status("200"), status("200")}, true, false, 0},
		{"mixed-case", common.Headers{status("200"), field("X-Upper", "1")}, true, false, 0},
		{"differing length", common.Headers{status("200"), field("content-length", "1"), field("content-length", "2")}, true, false, 0},
		{"same length", common.Headers{status("200"), field("content-length", "1"), field("content-length", "1")}, false, false, 200},
		{"switch", common.Headers{status("101")}, true, false, 0},
		{"continue", common.Headers{status("100")}, false, true, 0},
		{"processing", common.Headers{status("102")}, false, true, 0},
		{"early hints", common.Headers{status("103"), field("link", "</resource>")}, false, true, 103},
		{"auth", common.Headers{status("407")}, false, false, 407},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestClientSession(t, 256<<10)
			st := newTestClientStream(s)
			transport := observeResets(st)
			emit := func(h common.Headers) {
				st.SpdyStream.OnHeadersDecoded(qpack.QuicHeaderList{Headers: h}, false)
				s.runPostedTasks()
			}
			emit(tt.first)
			if tt.reset {
				if transport.firstReset() != core.BadApplicationPayload || st.initialHeaders != nil {
					t.Fatalf("reset %#x response %+v", transport.firstReset(), st.initialHeaders)
				}
				return
			}
			if transport.firstReset() != 0 || st.SpdyStream.FinishedReadingHeaders() == tt.interim {
				t.Fatalf("stream %+v", st.SpdyStream)
			}
			var r *common.HttpHeaderBlock
			var err error
			r, err = st.ReadInitialHeaders(func(h *common.HttpHeaderBlock, rv error) { r, err = h, rv })
			if tt.response == 0 {
				if err != base.ERR_IO_PENDING || r != nil {
					t.Fatalf("expected pending read, got %+v %v", r, err)
				}
			} else if err != nil || (headerblock.Get(headerblock.Consolidated(r), ":status") != strconv.Itoa(tt.response)) {
				t.Fatalf("response %+v %v", r, err)
			}
			if tt.interim {
				// QuicProxyClientSocket issues ReadInitialHeaders once. A 103
				// wakes this read before final response headers are available.
				emit(common.Headers{status("200")})
				want := 200
				if tt.response != 0 {
					want = tt.response
				}
				if err != nil || headerblock.Get(headerblock.Consolidated(r), ":status") != strconv.Itoa(want) || !st.SpdyStream.FinishedReadingHeaders() {
					t.Fatalf("final response %+v %v", r, err)
				}
			}
		})
	}
}

func TestALPSOnlyClientHintsAndOrigins(t *testing.T) {
	var s Session
	hints := core.AcceptCHFrame{Entries: []core.AcceptCHPair{
		{Origin: "https://proxy.example", Value: "first"},
		{Origin: "https://proxy.example", Value: "duplicate"},
		{Origin: "https://EXAMPLE.org", Value: "not canonical"},
		{Origin: "https://a.example:443", Value: "default port"},
		{Origin: "https://a.example/", Value: "has path"},
		{Origin: "https://b.example:8443", Value: "with port"},
		{Origin: "invalid", Value: "invalid"},
		{Origin: "custom://proxy.example:443", Value: "unregistered"},
	}}
	s.OnAcceptCHFrame(hints)
	if len(s.acceptCHEntriesReceivedViaALPS) != 0 {
		t.Fatal("client hints accepted from control stream")
	}
	s.OnAcceptCHFrameReceivedViaAlps(hints)
	if len(s.acceptCHEntriesReceivedViaALPS) != 2 || s.GetAcceptCHViaALPS(url.NewSchemeHostPort("https", "proxy.example", 443)) != "first" || s.GetAcceptCHViaALPS(url.NewSchemeHostPort("https", "b.example", 8443)) != "with port" {
		t.Fatalf("accepted hints %v", s.acceptCHEntriesReceivedViaALPS)
	}
	s.OnOriginFrame(core.OriginFrame{Origins: []string{"https://disabled.example"}})
	if len(s.receivedOrigins) != 0 {
		t.Fatal("processed ORIGIN with the feature disabled")
	}
	s.enableOriginFrame = NewParams().EnableOriginFrame
	s.OnOriginFrame(core.OriginFrame{Origins: []string{"https://proxy.example", "https://PROXY.EXAMPLE:443", "https://example.org/path", "invalid", "custom://example.org:443"}})
	if len(s.receivedOrigins) != 1 || s.receivedOrigins[0] != url.NewSchemeHostPort("https", "proxy.example", 443) {
		t.Fatalf("origins %v", s.receivedOrigins)
	}
	var list []string
	for i := 0; i < 25; i++ {
		list = append(list, fmt.Sprintf("https://a-%d.example", i))
	}
	s.OnOriginFrame(core.OriginFrame{Origins: list})
	if len(s.receivedOrigins) != 20 {
		t.Fatalf("origins %v", s.receivedOrigins)
	}
}

func TestInitialHeadersBeforeOrAfterRead(t *testing.T) {
	for _, pending := range []bool{false, true} {
		for _, withHints := range []bool{false, true} {
			s := newTestClientSession(t, quicMaxHeaderListSize)
			st := newTestClientStream(s)
			if st.readHeadersCallback != nil {
				t.Fatal("headers requested before ReadInitialHeaders")
			}
			var response *common.HttpHeaderBlock
			var err error
			if pending {
				if r, err := st.ReadInitialHeaders(func(h *common.HttpHeaderBlock, rv error) { response, err = h, rv }); r != nil || err != base.ERR_IO_PENDING || st.readHeadersCallback == nil {
					t.Fatalf("read did not enter pending state: %v, %v", r, err)
				}
			}
			emit := func(code, marker string) {
				st.SpdyStream.OnHeadersDecoded(qpack.QuicHeaderList{Headers: common.Headers{
					{Name: ":status", Value: code},
					{Name: "x-sequence", Value: marker},
				}}, false)
				if code == "200" && !withHints && response != nil {
					t.Fatal("final response delivered before yielding to the task runner")
				}
				s.runPostedTasks()
			}
			emit("100", "continue")
			if withHints {
				emit("103", "first")
				emit("103", "second")
			}
			emit("200", "final")
			if !pending && response != nil {
				t.Fatal("unrequested headers were delivered")
			}
			if !pending {
				response, err = st.ReadInitialHeaders(nil)
			}
			if err != nil || st.readHeadersCallback != nil || st.headersDelivered == withHints {
				t.Fatalf("pending %v hints %v response %+v, error %v", pending, withHints, response, err)
			}
			if withHints {
				if headerblock.Get(headerblock.Consolidated(response), ":status") != "103" || headerblock.Get(headerblock.Consolidated(response), "x-sequence") != "first" ||
					len(st.earlyHints) != 1 || headerblock.Get(headerblock.Consolidated(st.earlyHints[0]), "x-sequence") != "second" ||
					st.initialHeaders == nil || headerblock.Get(headerblock.Consolidated(st.initialHeaders), ":status") != "200" {
					t.Fatal("103 responses lost their original order")
				}
			} else if headerblock.Get(headerblock.Consolidated(response), ":status") != "200" || headerblock.Get(headerblock.Consolidated(response), "x-sequence") != "final" {
				t.Fatal("missing final response")
			}
			if withHints {
				for _, marker := range []string{"second", "final"} {
					next, rv := st.ReadInitialHeaders(nil)
					if rv != nil || headerblock.Get(headerblock.Consolidated(next), "x-sequence") != marker {
						t.Fatalf("expected %s, got %v, %v", marker, next, rv)
					}
				}
			}
		}
	}
}

func TestDeliverEmptyInitialHeaders(t *testing.T) {
	for _, pending := range []bool{false, true} {
		s := newTestClientSession(t, quicMaxHeaderListSize)
		st := newTestClientStream(s)
		var calls int
		var err error
		if pending {
			if _, rv := st.ReadInitialHeaders(func(_ *common.HttpHeaderBlock, rv error) { calls++; err = rv }); rv != base.ERR_IO_PENDING {
				t.Fatal("empty request unexpectedly completed")
			}
		}
		st.initialHeadersArrived = true
		st.initialHeaders = new(common.HttpHeaderBlock)
		st.notifyHandleOfInitialHeadersAvailableLater()
		s.runPostedTasks()
		if s.pendingTasks() != 0 || st.headersDelivered != pending {
			t.Fatalf("remaining notifications %d, delivered %v", s.pendingTasks(), st.headersDelivered)
		}
		if !pending {
			_, err = st.ReadInitialHeaders(nil)
		}
		if err != base.ERR_INVALID_RESPONSE || !st.headersDelivered {
			t.Fatalf("read with pending=%v returned %v", pending, err)
		}
		st.invokeCallbacksOnClose(base.ERR_CONNECTION_CLOSED)
		if pending && calls != 1 {
			t.Fatalf("callbacks %d", calls)
		}
	}
}

func TestStreamRequestStates(t *testing.T) {
	var request streamRequest
	if err := request.startRequest(nil); err != base.ERR_CONNECTION_CLOSED || request.nextState != stateNone {
		t.Fatalf("disconnected request: %v %v", err, request.nextState)
	}
	if err := request.doWaitForConfirmation(); err != nil || request.nextState != stateWaitForConfirmationComplete {
		t.Fatalf("proxy required an extra confirmation: %v %v", err, request.nextState)
	}
	if err := request.doLoop(base.ERR_CONNECTION_CLOSED); err != base.ERR_CONNECTION_CLOSED || request.nextState != stateNone {
		t.Fatalf("failed confirmation entered stream allocation: %v %v", err, request.nextState)
	}
	if err := request.doWaitForConfirmationComplete(nil); err != nil || request.nextState != stateRequestStream {
		t.Fatalf("confirmed request: %v %v", err, request.nextState)
	}
	stream := new(streamHandle)
	request.stream = stream
	request.nextState = stateRequestStreamComplete
	if err := request.doLoop(nil); err != nil || request.nextState != stateNone || request.releaseStream() != stream || request.stream != nil {
		t.Fatal("completed stream was not released exactly once")
	}
}

func TestStreamRequestFailureIsPosted(t *testing.T) {
	s := &Session{SpdySession: core.NewSpdySession(new(core.Session)), runner: &manualRunner{}}
	for _, cancel := range []bool{true, false} {
		h := s.createHandle()
		var result error
		r := &streamRequest{session: h, callback: func(err error) { result = err }}
		h.streamRequest = r
		r.OnRequestCompleteFailure(base.ERR_CONNECTION_CLOSED)
		if result != nil || s.pendingTasks() != 1 {
			t.Fatal("failure reentered the closing session")
		}
		if cancel {
			h.Close()
		}
		s.runPostedTasks()
		if cancel && result != nil || !cancel && result != base.ERR_CONNECTION_CLOSED {
			t.Fatalf("cancel %t: request completed with %v", cancel, result)
		}
	}
}

// An oversized 103 resets the stream during the header decoder callback.
// The same input can also end the stream before a final response arrives.
func TestInformationalFinDuringReset(t *testing.T) {
	for _, status := range []byte{0xd8, 0xd9} {
		for _, max := range []uint64{41, 42} {
			for _, fin := range []bool{false, true} {
				s := newTestClientSession(t, max)
				stream := newTestClientStream(s)
				transport := observeResets(stream)
				stream.OnStreamFrame(core.NewStreamFrame(uint32(stream.ID()), fin, 0, []byte{1, 3, 0, 0, status}))
				if (transport.firstReset() == core.HeadersTooLarge) != (max == 41) {
					t.Errorf("status %#x max %d FIN %t: reset %x", status, max, fin, transport.firstReset())
				}
				if status == 0xd8 && fin {
					if frame, ok := s.SpdySession.Err().(*core.ConnectionError); !ok || frame.InternalCode() != uint32(core.HTTPInvalidFrameSequenceOnSpdyStream) {
						t.Errorf("103 max %d FIN: missing incomplete response error after reset %x, got %v", max, transport.firstReset(), s.SpdySession.Err())
					}
				} else if s.SpdySession.Err() != nil {
					t.Errorf("status %#x max %d FIN %t: unexpected %v", status, max, fin, s.SpdySession.Err())
				}
			}
		}
	}
}

func TestHandleReadStateAtDetach(t *testing.T) {
	for _, finBefore := range []bool{false, true} {
		s := newTestClientSession(t, quicMaxHeaderListSize)
		st := newTestClientStream(s)
		st.SpdyStream.OnHeadersDecoded(qpack.QuicHeaderList{Headers: common.Headers{{Name: ":status", Value: "200"}}}, false)
		// IsClosed can already be true before the packet loop delivers its
		// final OnDataAvailable call. GOAWAY can also precede that FIN.
		fin := core.NewStreamFrame(uint32(st.ID()), true, 0, nil)
		if finBefore {
			st.OnStreamFrame(fin)
			if err := s.SpdySession.Err(); err != nil {
				t.Fatal(err)
			}
		}
		if st.isDoneReading() != finBefore {
			t.Errorf("FIN before detaching %t: wrong live read state", finBefore)
		}
		st.OnError(base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED)
		if !finBefore {
			st.OnStreamFrame(fin)
			if err := s.SpdySession.Err(); err != nil {
				t.Fatal(err)
			}
		}
		s.runPostedTasks()
		if st.isDoneReading() != finBefore {
			t.Errorf("FIN before detaching %t: lost saved read state", finBefore)
		}
		want := error(base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED)
		if finBefore {
			want = io.EOF
		}
		if n, err := st.ReadBody([]byte{0}, nil); n != 0 || err != want {
			t.Errorf("FIN before detaching %t: ReadBody = %d, %v, want %v", finBefore, n, err, want)
		}
	}
}
