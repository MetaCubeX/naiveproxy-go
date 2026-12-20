package http

import (
	"encoding/binary"
	"io"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/testutil/peer"
)

// The CONNECT parser owns the read buffer. Compare the exact request sizes
// as well as how much data it has removed from the underlying byte stream.
type connectTraceSocket struct {
	io.Writer
	sizes       strings.Builder
	first, step int
	wire        string
}

func (s *connectTraceSocket) Read(b []byte) (int, error) {
	limit := s.step
	if s.sizes.Len() == 0 {
		limit = s.first
	}
	s.sizes.WriteString(strconv.Itoa(len(b)) + ",")
	if len(s.wire) == 0 {
		return 0, io.EOF
	}
	if limit > 0 && limit < len(b) {
		b = b[:limit]
	}
	n := copy(b, s.wire)
	s.wire = s.wire[n:]
	return n, nil
}

func connectReadTrace(input string) []string {
	config := []byte(input[:5])
	socket := &connectTraceSocket{wire: input[5:], first: int(binary.LittleEndian.Uint16(config)), step: int(binary.LittleEndian.Uint16(config[2:]))}
	port := 80
	if config[4] != 0 {
		port = 443
	}
	parser := newTestStreamParser(socket, port)
	headers, err := parser.readTestHeaders()
	var status string
	var code int
	if err != nil {
		code = int(err.(base.NetError))
	} else {
		status = headers.StatusLine
	}
	return []string{strconv.Itoa(code), socket.sizes.String(), strconv.Itoa(len(socket.wire)), status, bit(err == nil && parser.isMoreDataBuffered())}
}

func TestConnectReadReference(t *testing.T) {
	if os.Getenv("CHROMIUM_HTTP_STREAM_REFERENCE") == "" {
		t.Skip("C++ reference not configured")
	}
	var cases []string
	add := func(first, step, securePort int, wire string) {
		cfg := binary.LittleEndian.AppendUint16(nil, uint16(first))
		cfg = binary.LittleEndian.AppendUint16(cfg, uint16(step))
		cases = append(cases, string(append(cfg, byte(securePort)))+wire)
	}
	for _, headers := range []string{
		"", "HTTP/1.", "HTTP/1.1 200 OK\r\n", "HTTP/1.1 200 OK\r\n\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
		"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
		"HTTP/1.0 407 Proxy Authentication Required\nProxy-Authenticate: Basic\n\n",
	} {
		for i := 0; i <= len(headers)+1; i++ {
			add(i, 0, 1, headers+"abc")
			add(i, 3, 0, headers)
		}
	}
	for _, length := range []int{4095, 4096, 4097, 8192, 8194, 262143, 262144, 262145} {
		const prefix = "HTTP/1.1 200 OK\r\nX: "
		headers := prefix + strings.Repeat("x", length-len(prefix)-4) + "\r\n\r\n"
		for _, step := range []int{0, 1371, 4096} {
			add(5, step, 1, headers+"extra")
		}
	}
	rng := rand.New(rand.NewSource(154))
	pick := func(v ...string) string { return v[rng.Intn(len(v))] }
	for i := 0; i < 3000; i++ {
		line := pick("HTTP/1.1 200 OK", "abcdHTTP/1.1 200", "xxxxxHTTP/1.1 200", "ICY 200 OK", "01234567", "HTTP/0.9", "HTTP/1.1 204", "HtTp/1.0 407", "HTTP/2.0 200")
		nl := pick("\n", "\r\n")
		var wire strings.Builder
		wire.WriteString(line + nl)
		for j := rng.Intn(5); j > 0; j-- {
			key := pick("Content-Length", "Location", "x", "Content-Disposition", "Transfer-Encoding")
			value := pick("chunked", "42", "0", "x", "\x00", "a,a", "a, b", "-1", "")
			wire.WriteString(key + ": " + value + nl)
		}
		wire.WriteString(pick("", "\n", "\r\n", "\r\n\x00data", "\r\nHTTP/1.1 200 OK\r\n\r\n"))
		add(rng.Intn(35), rng.Intn(19), rng.Intn(2), wire.String())
	}
	peer.Compare(t, "CHROMIUM_HTTP_STREAM_REFERENCE", cases, connectReadTrace)
}
