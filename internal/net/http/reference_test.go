package http

import (
	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/testutil/peer"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"testing"
)

func bit(v bool) string {
	if v {
		return "1"
	}
	return "0"
}
func projectHeaders(s string) []string {
	var req RequestHeaders
	req.AddHeadersFromString(s)
	a := tokenizeChallenge(s)
	raw := assembleRawHeaders(s)
	h := parseRawHeaders(raw)
	length := "-"
	if n, ok := h.GetContentLength(); ok {
		length = strconv.FormatInt(n, 10)
	}
	var lines strings.Builder
	var iter int
	for {
		f, ok := h.enumerateHeaderLines(&iter)
		if !ok {
			break
		}
		lines.WriteString(f.Name + ":" + f.Value + "\x00")
	}
	var realm string
	result := []string{base.Base64Encode(s), req.ToString(), a.scheme, a.base64Param(), bit(parseRealm(a, &realm)), strconv.Itoa(locateStartOfStatusLine([]byte(s))), strconv.Itoa(locateEndOfHeaders([]byte(s), 0)), raw, h.StatusLine, strconv.Itoa(h.StatusCode), length, bit(h.IsKeepAlive()), bit(h.IsChunkEncoded()), lines.String()}
	for _, k := range []string{"content-length", "content-disposition", "location", "proxy-authenticate", "x", "content-encoding", "padding-type-reply"} {
		values := ""
		for _, v := range h.headerValuesForTest(k) {
			values += v + "\x00"
		}
		result = append(result, values, bit(headersContainMultipleCopiesOfField(h, k)))
	}
	v, found := h.GetNormalizedHeader("padding-type-reply")
	if !found {
		v = "MISSING"
	}
	return append(result, v)
}
func TestHTTPReference(t *testing.T) {
	if os.Getenv("CHROMIUM_HTTP_REFERENCE") == "" {
		t.Skip("C++ reference not configured")
	}
	cases := []string{"", "HTTP/0.9", "HTTP/9.12 123456789012345678901234567890", "basic", "Basic realm=\"x\"", " ntlm =", "HTTP/2.0 200\r\nx:\n b\nx: d,e\r\n\r\n", "HTtp/1.0 200\tOK\nContent-Length: -0\r\n\n"}
	for i := 0; i <= 255; i++ {
		b := string([]byte{byte(i)})
		cases = append(cases, "X"+b+"a: a\r\n", "HTTP/1.1 200\r\nX:"+b+"d , \"a,b\"\r\n\r\n", "Basic x="+b+", z=y")
	}
	r := rand.New(rand.NewSource(123))
	picks := func(list ...string) string { return list[r.Intn(len(list))] }
	noise := func() string {
		chars := "a9A:+'/,\"=\x00\r\n\\\\ \t \v\xfc\x7f\t\t"
		b := make([]byte, r.Intn(19))
		for i := range b {
			b[i] = chars[r.Intn(len(chars))]
		}
		return string(b)
	}
	for i := 0; i < 25000; i++ {
		var b strings.Builder
		if i%4 == 0 {
			b.WriteString(picks("Basic ", "NTLM\t", "  ", noise()))
			for n := r.Intn(6); n > 0; n-- {
				b.WriteString(picks("realm=", noise(), "", "a=") + noise() + ",")
			}
		} else {
			b.WriteString(picks("HTtp/1.1", "http/2.0", "XxXHTTP/1.1", "HTTP/0.9", "HTTP/1.0", noise(), "HTTP/1.4", "HTTP/8.8"))
			b.WriteString(picks(" 200 foo", noise(), " 400", "  407invalid", "\t 100", " 03 \t ", "  123456789101112"))
			for n := r.Intn(9); n > 0; n-- {
				b.WriteString(picks("\r\n", "\n", "\r", "\n\t", "\r\n\r\n"))
				b.WriteString(picks("X", "x ", "Location", "Proxy-Connection", "content-Disposition", "content-encoding", "Content-Length", " connection", "Conversion", "Connection", "Transfer-Encoding", "proxy-authenticate", "padding-type-reply", noise()))
				b.WriteString(picks(": ", ":", ":\t", ":  ", ":", " "))
				b.WriteString(picks("Basic realm=test", "1", "Keep-Alive", "close", "0, \t1", "-1", "gzip, br", "", noise(), noise(), noise(), "1,1", "chunked", "a,\"b,c\""))
			}
		}
		cases = append(cases, b.String())
	}
	peer.Compare(t, "CHROMIUM_HTTP_REFERENCE", cases, projectHeaders)
}
