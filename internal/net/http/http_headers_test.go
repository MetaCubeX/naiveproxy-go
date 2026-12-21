package http

import (
	"bytes"
	"io"
	"strconv"
	"strings"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func (h *ResponseHeaders) headerValuesForTest(name string) []string {
	var iter int
	var values []string
	for {
		value, ok := h.EnumerateHeader(&iter, name)
		if !ok {
			return values
		}
		values = append(values, value)
	}
}

func TestRequestHeaders(t *testing.T) {
	var h RequestHeaders
	h.AddHeadersFromString(" X-One:\t hello \r\nempty:\r\nBad Key: b\r\nmissing\r\nhost: example\r\nX-onE: changed\r\nX-Invalid: foo\nbar\r\n\vm:\vff\f\r\nX-Null:\x00bad")
	h.SetHeader("HOST", "target")
	h.MergeFrom(RequestHeaders{{"x-one", "updated"}, {"X-Test", "1:2"}})
	if s := h.ToString(); s != "X-One: updated\r\nempty: \r\nhost: target\r\nm: \vff\r\nX-Test: 1:2\r\n\r\n" {
		t.Fatalf("%q", s)
	}
	h.RemoveHeader("EMPTY")
	if _, found := h.GetHeader("empty"); found {
		t.Fatal(h)
	}
	dup := h.Clone()
	dup.SetHeader("host", "other")
	if val, _ := h.GetHeader("Host"); val != "target" {
		t.Fatal(val)
	}
}
func TestResponseHeaders(t *testing.T) {
	h := tryToCreate("001HtTp/1.1  200Reason   \r\nX   : a,\"x,y\", ,b,\r\n\t c\r\nX:d\r\nProxy-Authenticate: Basic realm=\"a,b\",charset=UTF-8\nContent-Length: -0\n\n")
	if h == nil || h.StatusLine != "HTTP/1.1 200 Reason" || h.StatusCode != 200 || h.Version != HTTP11 || !h.IsKeepAlive() {
		t.Fatal(h)
	}
	if v := h.headerValuesForTest("x"); strings.Join(v, "|") != "a|\"x,y\"||b|c|d" {
		t.Fatal(v)
	}
	if v, ok := h.GetNormalizedHeader("x"); !ok || v != "a,\"x,y\", ,b, c, d" {
		t.Fatal(v)
	}
	if len(h.headerValuesForTest("proxy-authenticate")) != 1 {
		t.Fatal(h)
	}
	if n, ok := h.GetContentLength(); !ok || n != 0 {
		t.Fatal(n, ok)
	}
	if h = tryToCreate("HTTP/1.0 407\r\nConnection: proxy, close, keep-alive\r\nContent-Length: +1\r\n\r\n"); h.IsKeepAlive() {
		t.Fatal(h)
	}
	if _, ok := h.GetContentLength(); ok {
		t.Fatal(h)
	}
}

type limitedReadWriter struct {
	io.Reader
	io.Writer
	limit int
}

func (r *limitedReadWriter) Read(p []byte) (int, error) {
	if len(p) > r.limit {
		p = p[:r.limit]
	}
	return r.Reader.Read(p)
}

type inlineStream struct{ io.ReadWriter }

func (s inlineStream) ReadAsync(buf []byte, _ func(int, error)) (int, error)  { return s.Read(buf) }
func (s inlineStream) WriteAsync(buf []byte, _ func(int, error)) (int, error) { return s.Write(buf) }
func (s inlineStream) CloseWriteAsync(func(int, error)) error                 { return base.ERR_NOT_IMPLEMENTED }

func newTestStreamParser(socket io.ReadWriter, port int) *streamParser {
	p := newStreamParser(inlineStream{socket}, false, url.NewGURL("https://target.example:"+strconv.Itoa(port)), "CONNECT", new(base.GrowableIOBuffer))
	// The reference harness enters after SendRequest attached its response.
	p.response = new(responseInfo)
	return p
}

func (p *streamParser) readTestHeaders() (*ResponseHeaders, error) {
	response := p.response
	if err := p.readResponseHeaders(unexpectedCompletion); err != nil {
		return nil, err
	}
	return response.headers, nil
}

func TestReadHeaders(t *testing.T) {
	for _, tc := range []struct {
		wire string
		code int
		err  error
	}{
		{"", 0, base.ERR_EMPTY_RESPONSE},
		{"HTTP/1.1 200\r\n", 0, base.ERR_RESPONSE_HEADERS_TRUNCATED},
		{"HTTP/1.1 200\r\nX:\x00test\r\n\r\n", 0, base.ERR_INVALID_HTTP_RESPONSE},
		{"01234HTTP/1.1 403\r\n\r\n", 0, base.ERR_INVALID_HTTP_RESPONSE},
		{"abcdHTTP/1.1 403\r\n\r\n", 403, nil},
		{"HTTP/1.1 207\nContent-Length: 7, 8\n\n", 0, base.ERR_RESPONSE_HEADERS_MULTIPLE_CONTENT_LENGTH},
		{"HTTP/1.1 201\nContent-Length: 7, 7\r\n\r\n", 201, nil},
		{"HTTP/1.1 201\nTransfer-Encoding: Chunked\nContent-Length: 7, 8\n\n", 201, nil},
		{"HTTP/1.1 202\nLocation: a,b\nLocation: b\n\n", 0, base.ERR_RESPONSE_HEADERS_MULTIPLE_LOCATION},
		{"HTTP/1.1 202\nContent-Disposition: a,b\n\n", 0, base.ERR_RESPONSE_HEADERS_MULTIPLE_CONTENT_DISPOSITION},
		{"HTTP/1.1\t404\n\n", 200, nil},
		{"HTTP/1.1 500\nX-Long:" + strings.Repeat("a", maxHeaderBufSize), 0, base.ERR_RESPONSE_HEADERS_TOO_BIG},
	} {
		for _, size := range []int{1, 2, 3, 4, 7, 8, 16, 256, 8192} {
			socket := &limitedReadWriter{strings.NewReader(tc.wire), io.Discard, size}
			p := newTestStreamParser(socket, 80)
			h, err := p.readTestHeaders()
			if err != tc.err || err == nil && (h == nil || h.StatusCode != tc.code) {
				t.Fatalf("%q size %d: %+v %v", tc.wire[:minForTest(len(tc.wire), 100)], size, h, err)
			}
		}
	}
	p := newTestStreamParser(bytes.NewBufferString("HTTP/1.1 200 OK\r\n\r\nextra"), 443)
	if _, err := p.readTestHeaders(); err != nil || !p.isMoreDataBuffered() {
		t.Fatal(err)
	}
}
func minForTest(a, b int) int {
	if a < b {
		return a
	}
	return b
}
func TestAuthChallenge(t *testing.T) {
	for _, tc := range []struct {
		challenge string
		err       error
	}{
		{"Basic", base.ERR_PROXY_AUTH_REQUESTED},
		{"Basic realm=\"restricted\"", base.ERR_PROXY_AUTH_UNSUPPORTED},
		{"Basic xxx=1, x=\"yz,xxx\"", base.ERR_PROXY_AUTH_REQUESTED},
		{"digest nonce=\"a\",algorithm=SHA-256", base.ERR_PROXY_AUTH_REQUESTED},
		{"digest nonce=a,algorithm=blake", base.ERR_PROXY_AUTH_UNSUPPORTED},
		{"ntlm", base.ERR_PROXY_AUTH_REQUESTED},
		{"ntlm YQ==", base.ERR_PROXY_AUTH_UNSUPPORTED},
		{"", base.ERR_PROXY_AUTH_UNSUPPORTED},
	} {
		c := testAuthCache(testAuthOrigin, "user", "pass")
		a := testAuthController(c)
		a.maybeGenerateAuthToken(&requestInfo{method: "CONNECT"})
		var headers RequestHeaders
		a.addAuthorizationHeader(&headers)
		if got, _ := headers.GetHeader("proxy-authorization"); got != "Basic dXNlcjpwYXNz" {
			t.Fatal(got)
		}
		h := tryToCreate("HTTP/1.1 407 Proxy Authentication Required\nProxy-Authenticate: " + tc.challenge + "\n\n")
		if err := handleProxyAuthChallenge(a, &responseInfo{headers: h}); err != tc.err {
			t.Fatalf("%q: %v", tc.challenge, err)
		}
		b := testAuthController(c)
		b.maybeGenerateAuthToken(&requestInfo{method: "CONNECT"})
		if !b.identity.invalid || b.authToken != "" {
			t.Fatal("rejected proxy credentials remained cached")
		}
	}
}

func TestResponseHeaderCursor(t *testing.T) {
	h := tryToCreate("HTTP/1.1 200 OK\nX: a, , b\nY: c\nX: d\n\n")
	if first, ok := h.EnumerateHeader(nil, "x"); !ok || first != "a" {
		t.Fatalf("nil cursor: %q %v", first, ok)
	}
	var iter int
	for _, want := range []string{"a", "", "b", "d"} {
		if got, ok := h.EnumerateHeader(&iter, "x"); !ok || got != want {
			t.Fatalf("cursor %d: got %q %v, want %q", iter, got, ok, want)
		}
	}
	saved := iter
	if _, ok := h.EnumerateHeader(&iter, "X"); ok || iter != saved {
		t.Fatalf("cursor changed after final item: %d to %d", saved, iter)
	}
}

func TestStatusLineAndKeepAliveOrder(t *testing.T) {
	for _, tc := range []struct {
		raw, line string
		code      int
		keep      bool
	}{
		{"HTTP/0.9", "HTTP/0.9 200 OK", 200, false},
		{"HTTP/0.9 200\x00X: 1", "HTTP/1.0 200", 200, false},
		{"HTTP/2.0 4294967296  Reason  \x00", "HTTP/2.0 4294967296 Reason", 2147483647, true},
		{"HTTP/1.1  BAD\x00Proxy-Connection: keep-alive\x00Connection: close", "HTTP/1.1 200", 200, false},
		{"HTTP/1.0 200\x00Connection: other, keep-alive, close", "HTTP/1.0 200", 200, true},
	} {
		h := parseRawHeaders(tc.raw)
		if h.StatusLine != tc.line || h.StatusCode != tc.code || h.IsKeepAlive() != tc.keep || !strings.HasSuffix(h.rawHeaders, "\x00\x00") {
			t.Fatalf("raw %q: %+v", tc.raw, h)
		}
	}
}

func TestRequestHeaderPieces(t *testing.T) {
	for _, n := range []int{0, 31, 32, 65} {
		headers := make(RequestHeaders, n)
		for i := range headers {
			headers[i] = Header{"X", "a"}
		}
		if got, want := headers.ToString(), strings.Repeat("X: a\r\n", n)+"\r\n"; got != want {
			t.Fatalf("headers %d: %q", n, got)
		}
	}
}
