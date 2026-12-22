package http

import (
	"bytes"
	"io"
	"net"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

type finalReadSocket struct {
	net.Conn
	data     string
	finalErr error
	reads    int
}

func (s *finalReadSocket) Read(buf []byte) (int, error) {
	s.reads++
	n := copy(buf, s.data)
	s.data = s.data[n:]
	if s.data == "" {
		if n > 0 {
			return n, s.finalErr
		}
		return n, io.EOF
	}
	return n, nil
}

func (*finalReadSocket) Write(b []byte) (int, error) { return len(b), nil }

// Raw Go reads go through the same host binding as the CONNECT socket.
// The parser may satisfy subsequent reads synchronously from buffered bytes.
func hostHeaderReader(t *testing.T, socket net.Conn) (*streamParser, func() (*ResponseHeaders, error)) {
	runner := testutil.NewTaskRunner()
	t.Cleanup(runner.Close)
	stream := &base.HostStream{Conn: socket, Runner: runner}
	p := newStreamParser(stream, false, url.NewGURL("https://target.example:443"), "CONNECT", new(base.GrowableIOBuffer))
	p.response = new(responseInfo)
	return p, func() (*ResponseHeaders, error) {
		info := p.response
		_, err := testutil.Await(runner, func(done func(int, error)) (int, error) {
			return 0, p.readResponseHeaders(func(err error) { done(0, err) })
		})
		if err != nil {
			return nil, err
		}
		return info.headers, nil
	}
}

func TestInterimHeaderAndDeferredReadError(t *testing.T) {
	const early = "HTTP/1.1 103 Early Hints\r\n\r\n"
	const final = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	for _, tail := range []string{"", final[:10], final} {
		socket := &finalReadSocket{data: early + tail, finalErr: io.ErrUnexpectedEOF}
		parser, readHeaders := hostHeaderReader(t, socket)
		first, err := readHeaders()
		if err != nil || first == nil || first.StatusCode != 103 || parser.response == nil || first != parser.response.headers {
			t.Fatalf("interim header: %+v, %v", first, err)
		}
		last, err := readHeaders()
		if tail == final {
			if err != nil || last == nil || last.StatusCode != 200 {
				t.Fatalf("buffered final header: %+v, %v", last, err)
			}
		} else if err != io.ErrUnexpectedEOF || last != nil {
			t.Fatalf("tail %q: %+v, %v, want deferred read error", tail, last, err)
		}
		if parser.response != nil || socket.reads != 1 {
			t.Fatalf("retained response %v, socket reads %d", parser.response, socket.reads)
		}
	}
}

func TestFinalHeaderReadWithEOF(t *testing.T) {
	const ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
	const early = "HTTP/1.1 103 Early Hints\r\n\r\n"
	for _, tc := range []struct {
		data string
		err  error
	}{
		{"", base.ERR_EMPTY_RESPONSE},
		{ok[:len(ok)-1], base.ERR_RESPONSE_HEADERS_TRUNCATED},
		{ok, nil},
		{early + ok, nil},
	} {
		socket := &finalReadSocket{data: tc.data, finalErr: io.EOF}
		parser, readHeaders := hostHeaderReader(t, socket)
		headers, err := readHeaders()
		if tc.data == early+ok {
			if err != nil || headers.StatusCode != 103 || parser.responseHeaderStartOffset != -1 || parser.responseBodyLength != -1 || !parser.isMoreDataBuffered() {
				t.Fatalf("interim response: %+v %v", headers, err)
			}
			headers, err = readHeaders()
		}
		if err != tc.err || err == nil && (headers.StatusCode != 200 || parser.isMoreDataBuffered()) {
			t.Fatalf("wire %q: %+v %v", tc.data, headers, err)
		}
		if _, err := readHeaders(); err != base.ERR_CONNECTION_CLOSED {
			t.Fatalf("parser was not done: %v", err)
		}
	}
}

type partialHeaderWriter struct {
	bytes.Buffer
	limit int
}

func (w *partialHeaderWriter) Write(p []byte) (int, error) {
	if len(p) > w.limit {
		p = p[:w.limit]
	}
	return w.Buffer.Write(p)
}

func TestPartialRequestHeaderWrite(t *testing.T) {
	const line = "CONNECT target.example:443 HTTP/1.1\r\n"
	h := RequestHeaders{{"Host", "target.example:443"}}
	for _, limit := range []int{0, 1, 5, 1024} {
		w := &partialHeaderWriter{limit: limit}
		p := newTestStreamParser(w, 443)
		err := p.sendRequest(line, h, new(responseInfo), unexpectedCompletion)
		if p.requestHeaders != nil || p.ioState != parserNone {
			t.Fatal("send did not release request buffer")
		}
		if limit == 0 {
			if err != io.ErrShortWrite {
				t.Fatalf("zero write: %v", err)
			}
			continue
		}
		if err != nil || w.String() != line+h.ToString() {
			t.Fatalf("write limit %d: %q %v", limit, w.String(), err)
		}
	}
}

func TestStreamParserSendCallbackCanStartRead(t *testing.T) {
	raw := &finalHeaderConn{response: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"}
	w := &pendingHeaderWrite{StreamSocket: &inlineSocket{raw}}
	p := newTestStreamParser(raw, 443)
	p.streamSocket = w
	var response responseInfo
	calls := 0
	rv := p.sendRequest("CONNECT target.example:443 HTTP/1.1\r\n", nil, &response, func(err error) {
		calls++
		if err != nil || p.callback != nil || p.requestHeaders != nil {
			t.Fatalf("send still pending on callback entry: %v", err)
		}
		if err := p.readResponseHeaders(unexpectedCompletion); err != nil {
			t.Fatal(err)
		}
	})
	if rv != base.ERR_IO_PENDING || p.callback == nil || calls != 0 {
		t.Fatalf("send: %v, callbacks %d", rv, calls)
	}
	w.done(p.requestHeaders.BytesRemaining(), nil)
	if calls != 1 || p.callback != nil || response.headers == nil || response.headers.StatusCode != 200 {
		t.Fatalf("response: %+v, callbacks %d", response, calls)
	}
}

type noProgressHeaders struct {
	*finalReadSocket
	emptyReads int
}

func (s *noProgressHeaders) Read(buf []byte) (int, error) {
	if s.reads < s.emptyReads {
		s.reads++
		return 0, nil
	}
	return s.finalReadSocket.Read(buf)
}

func TestConnectEmptyReadIsNotEOF(t *testing.T) {
	socket := &noProgressHeaders{&finalReadSocket{data: "HTTP/1.1 200 OK\r\n\r\n"}, 1}
	_, readHeaders := hostHeaderReader(t, socket)
	h, err := readHeaders()
	if err != nil || h.StatusCode != 200 || socket.reads != 2 {
		t.Fatalf("read reply after zero progress: %v %v reads=%d", h, err, socket.reads)
	}
}

func TestConnectEmptyReadNoProgress(t *testing.T) {
	socket := &noProgressHeaders{&finalReadSocket{}, 100}
	_, readHeaders := hostHeaderReader(t, socket)
	if _, err := readHeaders(); err != io.ErrNoProgress || socket.reads != 100 {
		t.Fatalf("repeated empty reads: %v, reads=%d", err, socket.reads)
	}
}

func TestStreamParserResponseOwnership(t *testing.T) {
	const early = "HTTP/1.1 103 Early Hints\r\n\r\n"
	const final = "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n"
	socket := &finalReadSocket{data: early + final}
	p := newTestStreamParser(socket, 443)
	var response responseInfo
	if err := p.sendRequest("CONNECT target.example:443 HTTP/1.1\r\n", nil, &response, unexpectedCompletion); err != nil {
		t.Fatal(err)
	}
	if p.response != &response || response.headers != nil || response.connectionInfo != connectionUnknown {
		t.Fatalf("SendRequest did not attach the caller's response: %+v", response)
	}
	if err := p.readResponseHeaders(unexpectedCompletion); err != nil || p.response != &response || response.connectionInfo != connectionHTTP11 || response.headers.StatusCode != 103 {
		t.Fatalf("interim response: %+v, %v", response, err)
	}
	interim := response.headers
	if err := p.readResponseHeaders(unexpectedCompletion); err != nil || p.response != nil || response.connectionInfo != connectionHTTP10 || !p.responseIsKeepAlive || response.headers.StatusCode != 200 || response.wasFetchedViaSpdy || interim.StatusCode != 103 {
		t.Fatalf("final response: %+v, %v", response, err)
	}
	if socket.reads != 1 {
		t.Fatalf("read past buffered headers: %d reads", socket.reads)
	}
}

func TestStreamParserConnectionState(t *testing.T) {
	p := newTestStreamParser(&finalReadSocket{}, 443)
	p.connectionIsReused = true
	if err := p.readResponseHeaders(unexpectedCompletion); err != base.ERR_CONNECTION_CLOSED || p.response != nil {
		t.Fatalf("reused connection EOF: %v", err)
	}
	p = newTestStreamParser(&finalReadSocket{data: "abcdefgh"}, 443)
	info := p.response
	if err := p.readResponseHeaders(unexpectedCompletion); err != nil || p.response != nil || info.connectionInfo != connectionHTTP09 || p.responseIsKeepAlive {
		t.Fatalf("HTTP/0.9 response: %+v, %v", info, err)
	}
	p = newTestStreamParser(&finalReadSocket{data: "HTTP/1.1 200 OK\r\nContent-Length: 54\r\nConnection: close\r\n\r\n"}, 443)
	p.method = "HEAD"
	if err := p.readResponseHeaders(unexpectedCompletion); err != nil || p.responseBodyLength != 0 || p.responseIsKeepAlive || p.ioState != parserDone {
		t.Fatalf("HEAD response: %v", err)
	}
}
