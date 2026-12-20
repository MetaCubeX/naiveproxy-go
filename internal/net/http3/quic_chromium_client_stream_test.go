package http3

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	qh "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/http"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func newTestSpdySession(max uint64) *qh.SpdySession {
	s := qh.NewSpdySession()
	s.SetMaxInboundHeaderListSize(max)
	s.Initialize(nil, nil)
	return s
}

func TestPerformActionOnActiveStreams(t *testing.T) {
	first, second := new(Stream), new(Stream)
	s := Session{active: map[uint64]*Stream{0: first, 4: second}}
	count := 0
	s.performActionOnActiveStreams(func(*Stream) bool {
		count++
		return false
	})
	if count != 1 {
		t.Fatalf("action ran %d times after early exit", count)
	}
	seen := make(map[*Stream]int)
	s.performActionOnActiveStreams(func(stream *Stream) bool {
		delete(s.active, 0)
		delete(s.active, 4)
		s.active[8] = new(Stream)
		seen[stream]++
		return true
	})
	if len(seen) != 2 || seen[first] != 1 || seen[second] != 1 {
		t.Fatal("callbacks must run once per stream active at entry")
	}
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
func newTestClientStream(t *testing.T, s *Session) *Stream {
	t.Helper()
	if s.runner == nil {
		s.runner = &manualRunner{}
	}
	a, b := net.Pipe()
	t.Cleanup(func() { _ = b.Close() })
	pool := testSessionPool(t)
	cfg := pool.sslClientContext.NewQUICCryptoConfig(nil).ForServer("proxy.example", 443)
	c, err := pool.NewClientSession(a, testSessionAliasKey(443).SessionKey, false, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Initialize(s); err != nil {
		t.Fatal(err)
	}
	st := newStream(s, c.OpenStaticStream(0))
	st.createHandle()
	return st
}

func TestCompletedPreambleHandle(t *testing.T) {
	s := &Session{conn: new(core.Session), h3: newTestSpdySession(256 << 10)}
	// The first GET has finished, but the proxy still owns its handle.
	// A second GOAWAY may lower the boundary to that very stream ID.
	st := newTestClientStream(t, s)
	s.active = map[uint64]*Stream{st.ID(): st}
	s.h3.ControlStreamVisitor = s
	st.readEOF, st.writeClosed = true, true
	checkProxyState(t, st, true, true)
	if !s.h3.OnHttp3GoAway(4) || s.CanOpenStream() {
		t.Fatal("first GOAWAY")
	}
	checkProxyState(t, st, true, true)
	if !s.h3.OnHttp3GoAway(0) {
		t.Fatal("second GOAWAY")
	}
	checkProxyState(t, st, false, false)

	s = &Session{conn: new(core.Session), h3: newTestSpdySession(256 << 10)}
	st = newTestClientStream(t, s)
	s.active = map[uint64]*Stream{st.ID(): st}
	s.h3.ControlStreamVisitor = s
	st.readEOF, st.writeClosed = true, true
	reset := make(chan struct{})
	close(reset)
	st.readReset = reset
	st.onReadSideClosed()
	checkProxyState(t, st, false, false)
	st = newTestClientStream(t, s)
	s.active[st.ID()] = st
	s.err = net.ErrClosed
	s.notifyAllStreamsOfError(s.err)
	checkProxyState(t, st, false, false)
}

func TestDetachedHandleWrites(t *testing.T) {
	s := &Session{conn: new(core.Session), h3: newTestSpdySession(256 << 10)}
	st := newTestClientStream(t, s)
	st.onError(base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED)
	// WriteHeaders on a detached handle returns zero. The saved error
	// surfaces on the read, while a body writer sees it immediately.
	if err := st.WriteHeaders(new(common.HttpHeaderBlock), false); err != nil {
		t.Fatal(err)
	}
	if response, err := st.ReadResponse(context.Background()); response != nil || err != st.err {
		t.Fatal(response, err)
	}
	if n, err := st.Write([]byte("data")); n != 0 || err != st.err {
		t.Fatal(n, err)
	}
}

func TestDetachedSocketDoesNotCloseDecoder(t *testing.T) {
	for _, action := range []string{"read", "close"} {
		t.Run(action, func(t *testing.T) {
			s := &Session{conn: new(core.Session), h3: newTestSpdySession(quicMaxHeaderListSize)}
			st := newTestClientStream(t, s)
			s.active = map[uint64]*Stream{st.ID(): st}
			st.onHTTP3GoAway(0)
			// A transport reset can arrive while its decoder notification
			// is still waiting for the session lock. The old proxy handle
			// must not run OnClose on the detached stream.
			st.writeClosed, st.readEOF = true, true
			reset := make(chan struct{})
			close(reset)
			st.readReset = reset
			if action == "read" {
				if n, err := st.Read(make([]byte, 1)); n != 0 || err != io.EOF {
					t.Fatal(n, err)
				}
			} else if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			if st.streamClosed || s.active[st.ID()] != st {
				t.Fatal("proxy access closed a detached stream")
			}
			st.onReadSideClosed()
			if !st.streamClosed || len(s.active) != 0 {
				t.Fatal("decoder did not close on its own reset")
			}
		})
	}
}

func TestBodyCallbacksOnHandleDetach(t *testing.T) {
	s := &Session{conn: new(core.Session), h3: newTestSpdySession(quicMaxHeaderListSize)}
	st := newTestClientStream(t, s)
	st.h3 = qh.NewSpdyStream(s.h3, 0, new(headerTransport), st)
	st.h3.OnHeadersDecoded(qpack.QuicHeaderList{Headers: common.Headers{{Name: ":status", Value: "200"}}}, false)
	st.handleReadResult(nil)
	if _, err := st.ReadResponse(context.Background()); err != nil {
		t.Fatal(err)
	}
	// A notification can be spurious. It must neither complete the
	// callback nor reissue ReadBody, which treats a reset as EOF.
	buf := []byte{'x'}
	if n, rv := st.onDataAvailable(buf); n != 0 || rv != base.ERR_IO_PENDING || buf[0] != 'x' {
		t.Fatalf("spurious notification returned %d, %v, %q", n, rv, buf)
	}
	if n, rv := st.onReadComplete(1, nil); n != 1 || rv != nil {
		t.Fatalf("attached completion returned %d, %v", n, rv)
	}
	s.runPostedTasks()
	waiting := st.waitChannel()
	st.onError(base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED)
	s.runPostedTasks()
	select {
	case <-waiting:
	default:
		t.Fatal("detaching the handle did not run the pending callback")
	}
	if n, rv := st.onReadComplete(0, st.err); n != 0 || rv != io.EOF {
		t.Fatalf("detached completion returned %d, %v", n, rv)
	}
	// The decoder remains alive for the mandatory QPACK acknowledgment.
	// Neither a decoded trailer nor DATA may post a new handle callback.
	late := st.waitChannel()
	st.h3.OnDataFramePayload([]byte("late"))
	st.OnBodyAvailable()
	st.h3.OnHeadersDecoded(qpack.QuicHeaderList{Headers: common.Headers{{Name: "x-tail", Value: "1"}}}, false)
	if !st.h3.TrailersDecompressed() || s.pendingTasks() != 0 {
		t.Fatal("late trailers should be decoded without a posted notification")
	}
	st.OnHeadersUnblocked(nil)
	s.runPostedTasks()
	select {
	case <-late:
		t.Fatal("decoder reawakened a detached handle")
	default:
	}
}

func TestPostedStreamCallbacks(t *testing.T) {
	s := &Session{h3: newTestSpdySession(quicMaxHeaderListSize)}
	open := func(id uint64) *Stream {
		st := newTestClientStream(t, s)
		st.h3 = qh.NewSpdyStream(s.h3, id, new(headerTransport), st)
		if _, err := st.ReadInitialHeaders(nil); err != base.ERR_IO_PENDING {
			t.Fatal("unexpected synchronous response")
		}
		return st
	}
	accepted, rejected := open(0), open(4)
	bodyReady := accepted.waitChannel()
	for _, st := range []*Stream{accepted, rejected} {
		st.h3.OnHeadersDecoded(qpack.QuicHeaderList{Headers: common.Headers{{Name: ":status", Value: "200"}}}, false)
		st.h3.OnDataFramePayload([]byte("body"))
		st.handleReadResult(nil)
	}
	rejected.onError(base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED)
	if response, err := rejected.ReadInitialHeaders(nil); response != nil || err != base.ERR_IO_PENDING {
		t.Fatalf("rechecking a pending read bypassed InvokeCallbacksOnClose: %v, %v", response, err)
	}
	// This is already posted when DeliverInitialHeaders queues the body
	// notification. It must run first, after the initial header and close.
	rejected.postTask(func(*Stream) {
		if !accepted.headersDelivered || rejected.headersDelivered || rejected.responseErr != rejected.err {
			t.Fatal("posted responses ran out of order")
		}
		select {
		case <-bodyReady:
			t.Fatal("nested body notification ran before an earlier task")
		default:
		}
	})
	if !accepted.readHeadersPending || !rejected.readHeadersPending {
		t.Fatal("read completed before dispatching posted callbacks")
	}
	s.runPostedTasks()
	select {
	case <-bodyReady:
	default:
		t.Fatal("header delivery did not resume queued body")
	}
	if s.pendingTasks() != 0 {
		t.Fatal("tasks left pending")
	}

}

type headerTransport struct {
	fin     bool
	resets  []uint64
	decoder []byte
}

func (*headerTransport) PeekRegion(uint64) ([]byte, error) { return nil, nil }
func (*headerTransport) MarkConsumed(uint64)               {}
func (s *headerTransport) ReadState() core.StreamReadState {
	return core.StreamReadState{SequencerClosed: s.fin, FinReceived: s.fin}
}
func (s *headerTransport) ResetWithError(code uint64, maybeBundle func()) {
	if len(s.resets) == 0 {
		maybeBundle()
	}
	s.resets = append(s.resets, code)
}

func (*headerTransport) BufferedDataBytes() uint64   { return 0 }
func (*headerTransport) ScopedPacketFlusher() func() { return func() {} }
func (s *headerTransport) WriteOrBufferData(data []byte, _ bool) error {
	s.decoder = append(s.decoder, data...)
	return nil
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
		first  uint64
		count  int
	}{
		{"size", common.Headers{status}, true, false, qh.HeadersTooLarge, 1},
		{"size and status", nil, true, false, qh.HeadersTooLarge, 2},
		{"size and value", common.Headers{status, invalid}, true, false, qh.HeadersTooLarge, 2},
		{"value and status", common.Headers{invalid}, false, false, qh.BadApplicationPayload, 2},
		{"size, value and status", common.Headers{invalid}, true, false, qh.HeadersTooLarge, 3},
		{"size and status after FIN", nil, true, true, qh.HeadersTooLarge, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Session{h3: newTestSpdySession(quicMaxHeaderListSize)}
			transport := &headerTransport{fin: tc.fin}
			s.h3.Decoder.SetStreamSenderDelegate(qpack.NewSendStream(transport, qh.QpackDecoderStream))
			st := newTestClientStream(t, s)
			st.h3 = qh.NewSpdyStream(s.h3, 4, transport, st)
			st.h3.OnHeadersDecoded(qpack.QuicHeaderList{Headers: tc.fields}, tc.tooBig)
			if s.pendingTasks() != 0 || st.response != nil || st.h3.ResetCode != tc.first ||
				len(transport.resets) != tc.count || transport.resets[0] != tc.first {
				t.Fatalf("reset %#x, calls %x, notifications %d", st.h3.ResetCode, transport.resets, s.pendingTasks())
			}
			for _, code := range transport.resets[1:] {
				if code != qh.BadApplicationPayload {
					t.Fatalf("later reset code %#x", code)
				}
			}
			if !tc.fin && !bytes.Equal(transport.decoder, []byte{0x03, 0x44}) {
				t.Fatalf("first control frame bundled %x", transport.decoder)
			}
			s.h3.Decoder.FlushDecoderStream()
			var want []byte
			if !tc.fin {
				want = append([]byte{0x03}, bytes.Repeat([]byte{0x44}, tc.count)...)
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
			s := &Session{h3: newTestSpdySession(256 << 10)}
			st := newTestClientStream(t, s)
			st.h3 = qh.NewSpdyStream(s.h3, 0, new(headerTransport), st)
			emit := func(h common.Headers) {
				st.h3.OnHeadersDecoded(qpack.QuicHeaderList{Headers: h}, false)
				if st.h3.ResetCode == 0 {
					st.handleReadResult(nil)
				}
				s.runPostedTasks()
			}
			emit(tt.first)
			if tt.reset {
				if st.h3.ResetCode != qh.BadApplicationPayload || st.response != nil {
					t.Fatalf("reset %#x response %+v", st.h3.ResetCode, st.response)
				}
				return
			}
			if st.h3.ResetCode != 0 || st.h3.FinishedReadingHeaders() == tt.interim {
				t.Fatalf("stream %+v", st.h3)
			}
			r, err := st.ReadInitialHeaders(nil)
			if tt.response == 0 {
				if err != base.ERR_IO_PENDING || r != nil {
					t.Fatalf("expected pending read, got %+v %v", r, err)
				}
			} else if err != nil || (headerblock.Get(headerblock.Consolidated(r), ":status") != strconv.Itoa(tt.response) || r != st.response) {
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
				if r, err = st.ReadInitialHeaders(nil); err != nil || headerblock.Get(headerblock.Consolidated(r), ":status") != strconv.Itoa(want) || !st.h3.FinishedReadingHeaders() {
					t.Fatalf("final response %+v %v", r, err)
				}
			}
		})
	}
}

func TestZeroRTTRejectionWithoutALPS(t *testing.T) {
	settings := qh.SerializeSettingsFrame(qh.SettingsFrame{qh.SettingsMaxFieldSectionSize: 512})
	for _, rejected := range []bool{false, true} {
		s := &Session{h3: newTestSpdySession(quicMaxHeaderListSize)}
		if !s.ResumeApplicationState(settings) {
			t.Fatal("failed to restore cached SETTINGS")
		}
		if rejected {
			s.OnZeroRTTRejected()
		}
		// No ALPS extension. Omission of the cached limit in SETTINGS is
		// only permitted when the peer rejected early data.
		if accepted := s.h3.OnSettingsFrame(qh.SettingsFrame{}); accepted != rejected {
			t.Fatalf("rejected=%t, accepted SETTINGS=%t, error=%v", rejected, accepted, s.h3.Err)
		}
		if !rejected && (s.h3.Err == nil || s.h3.Err.Code != qh.HTTPZeroRTTResumptionSettingsMismatch) {
			t.Fatalf("wrong resumption error: %v", s.h3.Err)
		}
	}
	// The ALPS callback must also preserve a rejection already reported
	// by TLS. A reduced limit uses a different error code.
	s := &Session{h3: newTestSpdySession(quicMaxHeaderListSize)}
	if !s.ResumeApplicationState(settings) {
		t.Fatal("failed to restore cached SETTINGS")
	}
	s.OnZeroRTTRejected()
	reduced := qh.SerializeSettingsFrame(qh.SettingsFrame{qh.SettingsMaxFieldSectionSize: 511})
	if detail := s.OnAlpsData(reduced); detail != "error parsing setting" || s.h3.Err == nil || s.h3.Err.Code != qh.HTTPZeroRTTRejectionSettingsMismatch {
		t.Fatalf("ALPS: %q, error=%v", detail, s.h3.Err)
	}
}

func TestALPSOnlyClientHintsAndOrigins(t *testing.T) {
	var s Session
	hints := qh.AcceptCHFrame{Entries: []qh.AcceptCHPair{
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
	if len(s.acceptCHEntriesReceivedViaALPS) != 2 || s.GetAcceptCHViaALPS(url.CheckedHTTPSOrigin("proxy.example", 443)) != "first" || s.GetAcceptCHViaALPS(url.CheckedHTTPSOrigin("b.example", 8443)) != "with port" {
		t.Fatalf("accepted hints %v", s.acceptCHEntriesReceivedViaALPS)
	}
	s.OnOriginFrame(qh.OriginFrame{Origins: []string{"https://proxy.example", "https://PROXY.EXAMPLE:443", "https://example.org/path", "invalid", "custom://example.org:443"}})
	if _, ok := s.receivedOrigins[url.SchemeHostPort{Scheme: "https", Host: "proxy.example", Port: 443}]; !ok || len(s.receivedOrigins) != 1 {
		t.Fatalf("origins %v", s.receivedOrigins)
	}
	var list []string
	for i := 0; i < 25; i++ {
		list = append(list, fmt.Sprintf("https://a-%d.example", i))
	}
	s.OnOriginFrame(qh.OriginFrame{Origins: list})
	if len(s.receivedOrigins) != 20 {
		t.Fatalf("origins %v", s.receivedOrigins)
	}
}

func TestInitialHeadersBeforeOrAfterRead(t *testing.T) {
	for _, pending := range []bool{false, true} {
		for _, withHints := range []bool{false, true} {
			s := &Session{h3: newTestSpdySession(quicMaxHeaderListSize)}
			st := newTestClientStream(t, s)
			if st.readHeadersPending {
				t.Fatal("headers requested before ReadInitialHeaders")
			}
			st.h3 = qh.NewSpdyStream(s.h3, 4, new(headerTransport), st)
			if pending {
				if r, err := st.ReadInitialHeaders(nil); r != nil || err != base.ERR_IO_PENDING || !st.readHeadersPending {
					t.Fatalf("read did not enter pending state: %v, %v", r, err)
				}
			}
			emit := func(code, marker string) {
				st.h3.OnHeadersDecoded(qpack.QuicHeaderList{Headers: common.Headers{
					{Name: ":status", Value: code},
					{Name: "x-sequence", Value: marker},
				}}, false)
				if code == "200" && !withHints && st.response != nil {
					t.Fatal("final response delivered inside the decoder")
				}
				st.handleReadResult(nil)
				if code == "200" && !withHints && st.response != nil {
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
			if !pending && st.response != nil {
				t.Fatal("unrequested headers were delivered")
			}
			response, err := st.ReadInitialHeaders(nil)
			if err != nil || st.readHeadersPending || st.headersDelivered == withHints {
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
			if again, err := st.ReadInitialHeaders(nil); again != response || err != nil {
				t.Fatal("proxy issued a second ReadInitialHeaders")
			}
		}
	}
}

func TestDeliverEmptyInitialHeaders(t *testing.T) {
	for _, pending := range []bool{false, true} {
		s := &Session{h3: newTestSpdySession(quicMaxHeaderListSize)}
		st := newTestClientStream(t, s)
		if pending {
			if _, err := st.ReadInitialHeaders(nil); err != base.ERR_IO_PENDING {
				t.Fatal("empty request unexpectedly completed")
			}
		}
		st.initialHeadersArrived = true
		st.initialHeaders = new(common.HttpHeaderBlock)
		st.postTask((*Stream).notifyHandleOfInitialHeadersAvailable)
		s.runPostedTasks()
		if s.pendingTasks() != 0 || st.headersDelivered != pending {
			t.Fatalf("remaining notifications %d, delivered %v", s.pendingTasks(), st.headersDelivered)
		}
		for i := 0; i < 2; i++ {
			if response, err := st.ReadInitialHeaders(nil); err != base.ERR_INVALID_RESPONSE || response != nil || !st.headersDelivered {
				t.Fatalf("read %d with pending=%v returned %v %v", i, pending, response, err)
			}
		}
		// A later close must not re-run the completed callback.
		st.invokeCallbacksOnClose()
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
	stream := new(quicProxyClientSocket)
	request.stream = stream
	request.nextState = stateRequestStreamComplete
	if err := request.doLoop(nil); err != nil || request.nextState != stateNone || request.releaseStream() != stream || request.stream != nil {
		t.Fatal("completed stream was not released exactly once")
	}
}

type finalHeaderTransport struct {
	headerTransport
	wire   []byte
	offset uint64
}

func (s *finalHeaderTransport) PeekRegion(n uint64) ([]byte, error) {
	if n < uint64(len(s.wire)) {
		return s.wire[n:], nil
	}
	if s.ReadState().SequencerClosed {
		return nil, io.EOF
	}
	return nil, nil
}
func (s *finalHeaderTransport) MarkConsumed(n uint64) { s.offset += n }
func (s *finalHeaderTransport) ReadState() core.StreamReadState {
	return core.StreamReadState{FinReceived: s.fin, SequencerClosed: s.fin && s.offset == uint64(len(s.wire))}
}

// An oversized 103 resets the stream during the header decoder callback.
// The same input can also end the stream before a final response arrives.
func TestInformationalFinDuringReset(t *testing.T) {
	for _, status := range []byte{0xd8, 0xd9} {
		for _, max := range []uint64{41, 42} {
			for _, fin := range []bool{false, true} {
				s := &Session{h3: newTestSpdySession(max)}
				stream := newTestClientStream(t, s)
				transport := &finalHeaderTransport{wire: []byte{1, 3, 0, 0, status}}
				transport.fin = fin
				stream.h3 = qh.NewSpdyStream(s.h3, 4, transport, stream)
				err := stream.h3.OnDataAvailable()
				if err != nil && err != io.EOF {
					t.Fatal(err)
				}
				if (stream.h3.ResetCode == qh.HeadersTooLarge) != (max == 41) {
					t.Errorf("status %#x max %d FIN %t: reset %x", status, max, fin, stream.h3.ResetCode)
				}
				if status == 0xd8 && fin {
					if s.h3.Err == nil || s.h3.Err.Code != qh.HTTPInvalidFrameSequenceOnSpdyStream {
						t.Errorf("103 max %d FIN: missing incomplete response error after reset %x, got %v", max, stream.h3.ResetCode, s.h3.Err)
					}
				} else if s.h3.Err != nil {
					t.Errorf("status %#x max %d FIN %t: unexpected %v", status, max, fin, s.h3.Err)
				}
			}
		}
	}
}

func TestHandleReadStateAtDetach(t *testing.T) {
	for _, finBefore := range []bool{false, true} {
		s := &Session{h3: newTestSpdySession(quicMaxHeaderListSize)}
		st := newTestClientStream(t, s)
		transport := new(headerTransport)
		st.h3 = qh.NewSpdyStream(s.h3, 0, transport, st)
		st.h3.OnHeadersDecoded(qpack.QuicHeaderList{Headers: common.Headers{{Name: ":status", Value: "200"}}}, false)
		// IsClosed can already be true before the packet loop delivers its
		// final OnDataAvailable call. GOAWAY can also precede that FIN.
		transport.fin = finBefore
		if st.isDoneReading() != finBefore {
			t.Errorf("FIN before detaching %t: wrong live read state", finBefore)
		}
		st.onError(base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED)
		transport.fin = true
		s.runPostedTasks()
		if st.isDoneReading() != finBefore {
			t.Errorf("FIN before detaching %t: lost saved read state", finBefore)
		}
		want := error(base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED)
		if finBefore {
			want = io.EOF
		}
		if n, err := st.readBody([]byte{0}); n != 0 || err != want {
			t.Errorf("FIN before detaching %t: ReadBody = %d, %v, want %v", finBefore, n, err, want)
		}
	}
}
