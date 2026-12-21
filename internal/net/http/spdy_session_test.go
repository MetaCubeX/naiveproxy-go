package http

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

var connectRequest = testutil.Request{
	Priority: base.DefaultPriority,
	Headers:  common.Headers{{Name: ":method", Value: "CONNECT"}, {Name: ":authority", Value: "test.example:443"}},
}

func paddedDataIR(streamID uint32, data []byte, fin bool, padding int) *wire.DataIR {
	ir := wire.NewDataIR(streamID, data)
	ir.Fin = fin
	ir.SetPaddingLen(padding)
	return ir
}

// Match the two receive windows selected by Naive's BuildURLRequestContext.
const (
	sessionMaxRecvWindowSize = 128 * 1024 * 1024
	streamMaxRecvWindowSize  = 64 * 1024 * 1024
)

func testInitialSettings() wire.SettingsMap {
	return addDefaultHTTP2Settings(wire.SettingsMap{decoder.InitialWindowSize: streamMaxRecvWindowSize})
}

func testSessionPool(t *testing.T, properties *serverproperties.ServerProperties) *spdySessionPool {
	runner := testutil.NewTaskRunner()
	t.Cleanup(runner.Close)
	pool := newSpdySessionPool(runner, properties, sessionMaxRecvWindowSize, testInitialSettings())
	t.Cleanup(func() { runner.Call(pool.Close) })
	return pool
}

// Most wire tests need a single session without a controlling client.
func createTestSession(t *testing.T, key SpdySessionKey, conn ssl.ClientSocket, pool *spdySessionPool) (*spdySession, error) {
	var entry spdy.Session
	var err error
	pool.runner.Call(func() { entry, err = pool.CreateAvailableSessionFromSocket(key, conn) })
	if err != nil {
		return nil, err
	}
	return entry.(*spdySession), nil
}

func pipeSession(t *testing.T, alps []byte) (*spdySession, net.Conn) {
	t.Helper()
	return pipeSessionWithProperties(t, SpdySessionKey{}, serverproperties.NewServerProperties(), alps)
}

func pipeSessionWithProperties(t *testing.T, key SpdySessionKey, properties *serverproperties.ServerProperties, alps []byte) (*spdySession, net.Conn) {
	t.Helper()
	client, server := net.Pipe()
	pool := testSessionPool(t, properties)
	s, err := createTestSession(t, key, &testutil.SSLClientSocket{Conn: client, ALPS: alps, Runner: pool.runner}, pool)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close(); server.Close() })
	server.SetDeadline(time.Now().Add(5 * time.Second))
	client.SetDeadline(time.Now().Add(6 * time.Second))
	preface := make([]byte, len(wire.ConnectionHeaderPrefix))
	if _, err := io.ReadFull(server, preface); err != nil || string(preface) != wire.ConnectionHeaderPrefix {
		t.Fatalf("preface %q: %v", preface, err)
	}
	checkFrame(t, server, "000018040000000000000100010000000200000000000404000000000600040000")
	checkFrame(t, server, "00000408000000000007ff0001")
	return s, server
}
func readFrame(r io.Reader) ([]byte, error) {
	var h [9]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := int(h[0])<<16 | int(h[1])<<8 | int(h[2])
	b := make([]byte, 9+n)
	copy(b, h[:])
	_, err := io.ReadFull(r, b[9:])
	return b, err
}
func frame(t *testing.T, r io.Reader) []byte {
	t.Helper()
	b, err := readFrame(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func checkFrame(t *testing.T, r io.Reader, want string) {
	t.Helper()
	if got := hex.EncodeToString(frame(t, r)); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}
func sendFrames(t *testing.T, w io.Writer, frames ...[]byte) {
	t.Helper()
	for _, f := range frames {
		if _, err := w.Write(f); err != nil {
			t.Fatal(err)
		}
	}
}

type openResult struct {
	st  testutil.Stream
	err error
}

func startOpen(ctx context.Context, s *spdySession, r testutil.Request) <-chan openResult {
	done := make(chan openResult, 1)
	go func() { st, err := testutil.OpenRequest(ctx, s, r); done <- openResult{st, err} }()
	return done
}
func expectOpen(t *testing.T, c <-chan openResult) testutil.Stream {
	t.Helper()
	select {
	case o := <-c:
		if o.err != nil {
			t.Fatal(o.err)
		}
		return o.st
	case <-time.After(3 * time.Second):
		t.Fatal("request headers blocked")
		return nil
	}
}
func openStream(t *testing.T, s *spdySession, server net.Conn, id uint32) testutil.Stream {
	t.Helper()
	done := startOpen(context.Background(), s, connectRequest)
	b := frame(t, server)
	if b[3] != 1 || b[4] != 0x24 || binary.BigEndian.Uint32(b[5:]) != id {
		t.Fatalf("unexpected HEADERS %x", b)
	}
	return expectOpen(t, done)
}
func readResponse(t *testing.T, st testutil.Stream, want int) *testutil.Response {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r, err := testutil.ReadResponse(ctx, st)
	if err != nil || r.StatusCode != want || r.Body != st {
		t.Fatalf("response %+v: %v", r, err)
	}
	return r
}
func checkPaddedReset(t *testing.T, r io.Reader, id uint32, code decoder.ErrorCode) {
	t.Helper()
	data := frame(t, r)
	if data[3] != 0 || data[4] != 9 || binary.BigEndian.Uint32(data[5:]) != id || len(data)+13 < 48 || len(data)+13 > 72 || int(data[9]) != len(data)-10 || !bytes.Equal(data[10:], make([]byte, len(data)-10)) {
		t.Fatalf("bad reset padding %x", data)
	}
	b := frame(t, r)
	if b[3] != 3 || len(b) != 13 || binary.BigEndian.Uint32(b[5:]) != id || binary.BigEndian.Uint32(b[9:]) != uint32(code) {
		t.Fatalf("bad reset %x", b)
	}
}

// Frame bytes and ordered input fields captured with the bundled v154
// AArch64 executable against a local TLS h2 server. The dummy user is
// demo:pass. Holding stream 5 open exercises the exclusive dependency of 7.
func TestNaiveCapture(t *testing.T) {
	s, server := pipeSession(t, nil)
	var f wire.Framer
	freeze := func(h common.Headers, p base.RequestPriority, end bool, want string) testutil.Stream {
		c := startOpen(context.Background(), s, testutil.Request{Headers: h, Priority: p, EndStream: end})
		checkFrame(t, server, want)
		return expectOpen(t, c)
	}
	const ok = "\x88"
	preamble := common.Headers{
		{Name: ":method", Value: "GET"},
		{Name: ":authority", Value: "proxy.example:53107"},
		{Name: ":scheme", Value: "https"},
		{Name: ":path", Value: "/"},
		{Name: "sec-ch-ua", Value: "\"Chromium\";v=\"154\", \"Google Chrome\";v=\"154\", \"Not A(Brand\";v=\"99\""},
		{Name: "sec-ch-ua-mobile", Value: "?0"},
		{Name: "sec-ch-ua-platform", Value: "\"Linux\""},
		{Name: "upgrade-insecure-requests", Value: "1"},
		{Name: "user-agent", Value: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Safari/537.36"},
		{Name: "accept", Value: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"},
		{Name: "sec-fetch-site", Value: "none"},
		{Name: "sec-fetch-mode", Value: "navigate"},
		{Name: "sec-fetch-user", Value: "?1"},
		{Name: "sec-fetch-dest", Value: "document"},
		{Name: "accept-encoding", Value: "gzip, deflate, br, zstd"},
		{Name: "accept-language", Value: "en-US,en;q=0.9"},
		{Name: "priority", Value: "u=0, i"},
	}
	connect := common.Headers{
		{Name: ":method", Value: "CONNECT"},
		{Name: ":authority", Value: "target.example:443"},
		{Name: "padding", Value: "#*!\"$@*@@,@!\"#@*XXXXX"},
		{Name: "x-test", Value: "value"},
		{Name: "padding-type-request", Value: "1, 0"},
		{Name: "proxy-authorization", Value: "Basic ZGVtbzpwYXNz"},
	}
	first := freeze(preamble, base.Highest, true, "0001c201250000000180000000ff82418eaec3f9f4b97c8e9ae82dc6d9081d878440874148b1275ad1ffb8fe6f4f61e935b4ff3f7de0fe42db5fcfd29fce239e6a0aa5e9ec3d25fe7efbc1fc85b6bf9fa53f9d274a90ff576c1d527f3f7de0fe5f7ff9408b4148b1275ad1ad49e33505023f30408d4148b1275ad1ad5d034ca7b29f07224c696e7578224092b6b9ac1c8558d520a4b6c2ad617b5a54251f01317aced07f66a281b0dae053fafc087ed4ce6aadf2a7979c89c6bfb521aeba0bc8b1e632586d975765c53facd8f7e8cff4a506ea5531149d4ffda97a7b0f49580b6d2e05c0b814dc394761986d975765cf53e5497ca589d34d1f43aeba0c41a4c7a98f33a69a3fdf9a68fa1d75d0620d263d4c79a68fbed00177fe8d48e62b03ee697e8d48e62b1e0b1d7f46a4731581d754df5f2c7cfdf6800bbdf43aeba0c41a4c7a9841a6a8b22c5f249c754c5fbef046cfdf6800bbbf408a4148b4a549275906497f83a8f517408a4148b4a549275a93c85f86a87dcd30d25f408a4148b4a549275ad416cf023f31408a4148b4a549275a42a13f8690e4b692d49f50929bd9abfa5242cb40d25fa523b3e94f684c9f518b2d4b70ddf45abefb4005df4086aec31ec327d785b6007d286f")
	sendFrames(t, server, f.SerializeSettings(&wire.SettingsIR{}), f.SerializeSettings(&wire.SettingsIR{IsAck: true}), f.SerializeUnknown(wire.NewUnknownIR(1, decoder.Headers, 5, []byte(ok))))
	readResponse(t, first, 200)
	checkFrame(t, server, "000000040100000000")
	second := freeze(connect, base.DefaultPriority, false, "00006c01240000000380000000920207434f4e4e454354418d48ec98a95cbe474d7416e34d334085ac72486aa615232a212224402a40402c40212223402a58585858584085f2b24a84ff84ee3a2d2f408fac72486aa6593eab2ad617b5a5427f830fd280718fba34188a7ee2e298fdd7e39fe69f7f")
	sendFrames(t, server, f.SerializeUnknown(wire.NewUnknownIR(3, decoder.Headers, 4, []byte(ok+"\x00\x12padding-type-reply\x011"))))
	if got := headerblock.Get(readResponse(t, second, 200).Headers, "Padding-Type-Reply"); got != "1" {
		t.Fatalf("padding reply %q", got)
	}
	third := freeze(preamble, base.Highest, true, "00001601250000000580000000ff82d08784cfcecdcccbcac9c8c7c6c5c4c3")
	if err := second.Close(); err != nil {
		t.Fatal(err)
	}
	checkPaddedReset(t, server, 3, decoder.Cancel)
	connect[2].Value = ")\"?@*,&!*?,<\"#<;XXXX"
	fourth := freeze(connect, base.DefaultPriority, false, "00002901240000000780000005920207434f4e4e454354c27f021429223f402a2c26212a3f2c3c22233c3b58585858c1c0bf")
	sendFrames(t, server, f.SerializeUnknown(wire.NewUnknownIR(5, decoder.Headers, 5, []byte(ok))), f.SerializeUnknown(wire.NewUnknownIR(7, decoder.Headers, 4, []byte(ok))))
	readResponse(t, third, 200)
	readResponse(t, fourth, 200)
	if !s.CanOpenStream() {
		t.Fatal(s.Err())
	}
}

func TestFastOpenAndHalfClose(t *testing.T) {
	var f wire.Framer
	s, server := pipeSession(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := startOpen(ctx, s, connectRequest)
	frame(t, server)
	st := expectOpen(t, done)
	cancel()
	if st.(*testSpdyStream).ID() != 1 || st.LocalAddr() == nil || st.RemoteAddr() == nil {
		t.Fatal("address")
	}
	sent := make(chan error, 1)
	go func() { _, err := st.Write([]byte("payload")); sent <- err }()
	checkFrame(t, server, "0000070000000000017061796c6f6164")
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	h := headerblock.New(common.Headers{{Name: ":status", Value: "100"}})
	sendFrames(t, server, f.SerializeHeaders(wire.NewHeadersIR(1, h)), f.SerializeUnknown(wire.NewUnknownIR(1, decoder.Headers, 0, nil)), f.SerializeUnknown(wire.NewUnknownIR(1, decoder.Continuation, 4, []byte{0x88})))
	readResponse(t, st, 200)
	sendFrames(t, server, f.SerializeData(paddedDataIR(1, []byte("part1"), false, 2)), f.SerializeData(paddedDataIR(1, []byte("part2"), true, 7)))
	checkFrame(t, server, "000000000100000001")
	b, err := io.ReadAll(st)
	if err != nil || string(b) != "part1part2" {
		t.Fatalf("read %q: %v", b, err)
	}
	if err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Write([]byte("x")); !errors.Is(err, base.ERR_SOCKET_NOT_CONNECTED) || !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	st.Close()
	if _, err := st.Read(b); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
}

func TestStreamResetAndGoAway(t *testing.T) {
	var f wire.Framer
	s, server := pipeSession(t, nil)
	a := openStream(t, s, server, 1)
	b := openStream(t, s, server, 3)
	c := openStream(t, s, server, 5)
	sendFrames(t, server, f.SerializeData(wire.NewDataIR(3, []byte("data before headers"))))
	checkPaddedReset(t, server, 3, decoder.ProtocolError)
	if _, err := b.ReadResponse(context.Background()); err != base.ERR_HTTP2_PROTOCOL_ERROR {
		t.Fatal(err)
	}
	sendFrames(t, server, f.SerializeGoAway(wire.NewGoAwayIR(1, decoder.NoError, "drain")))
	if _, err := c.ReadResponse(context.Background()); err != base.ERR_HTTP2_SERVER_REFUSED_STREAM {
		t.Fatal(err)
	}
	if s.CanOpenStream() {
		t.Fatal("GOAWAY session still available")
	}
	// StartGoingAway fails the pending and rejected requests. A new
	// StartRequest sees STATE_GOING_AWAY instead, while stream 1 is active.
	if _, err := testutil.OpenRequest(context.Background(), s, connectRequest); err != base.ERR_FAILED {
		t.Fatal(err)
	}
	sendFrames(t, server, f.SerializeUnknown(wire.NewUnknownIR(1, decoder.Headers, 4, []byte{0x88})), f.SerializeData(&wire.DataIR{StreamID: 1, Data: []byte("draining"), Fin: true}))
	readResponse(t, a, 200)
	checkFrame(t, server, "000000000100000001")
	bts, err := io.ReadAll(a)
	if err != nil || string(bts) != "draining" {
		t.Fatalf("%q %v", bts, err)
	}
	if _, err := server.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("session did not close", err)
	}
	if _, err := testutil.OpenRequest(context.Background(), s, connectRequest); err != base.ERR_CONNECTION_CLOSED {
		t.Fatalf("new request after drain: %v", err)
	}
}

// Only live peer tests run on a separate goroutine. A manual runner is
// stepped by the test itself.
func (s *spdySession) call(task func()) {
	if runner, ok := s.runner.(*chromium.SingleThreadTaskRunner); ok {
		runner.Call(task)
	} else {
		task()
	}
}

func (s *spdySession) Err() (err error) {
	s.call(func() {
		err = s.errorOnClose
		if err == nil {
			err = s.errorOnUnavailable
		}
	})
	return
}

func (s *spdySession) CanOpenStream() (ok bool) {
	s.call(func() { ok = s.availabilityState == available })
	return
}

func (s *spdySession) Close() error {
	s.call(func() {
		s.abort(net.ErrClosed)
		s.pool.removeUnavailableSession(s)
	})
	return nil
}

func (r *spdyStreamRequest) startRequest(s *spdySession, priority base.RequestPriority) error {
	r.session = s
	return r.StartRequest(context.Background(), priority, nil)
}

func (s *spdySession) RequestStream(ctx context.Context, onQueued func()) (testutil.RequestStream, error) {
	req := s.NewStreamRequest().(*spdyStreamRequest)
	done := make(chan error, 1)
	s.call(func() {
		err := req.StartRequest(ctx, base.DefaultPriority, func(err error) { done <- err })
		if err != base.ERR_IO_PENDING {
			done <- err
		} else if onQueued != nil {
			onQueued()
		}
	})
	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
	}
	var result *testSpdyStream
	s.call(func() {
		if ctx.Err() != nil {
			if req.stream != nil {
				req.stream.Cancel(base.ERR_ABORTED)
			}
			req.CancelRequest()
			err = ctx.Err()
		} else if err == nil {
			stream := req.ReleaseStream().(*spdyStream)
			if stream.isClosed() {
				err = stream.closedError()
			} else {
				result = bindTestStream(stream)
			}
		}
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
