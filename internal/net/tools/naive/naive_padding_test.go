package naive

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

type captureSocket struct {
	net.Conn
	reads  *bytes.Reader
	data   bytes.Buffer
	writes []int
	limit  int
	closed bool
	err    error
}

func (s *captureSocket) Read(b []byte) (int, error) { return s.reads.Read(b) }
func (s *captureSocket) Write(b []byte) (int, error) {
	s.writes = append(s.writes, len(b))
	if s.limit > 0 && len(b) > s.limit {
		b = b[:s.limit]
	}
	n, _ := s.data.Write(b)
	return n, s.err
}

func (s *captureSocket) Close() error { s.closed = true; return nil }

type sequenceReader uint64

func (s *sequenceReader) Read(b []byte) (int, error) {
	*s = *s*6364136223846793005 + 1442695040888963407
	binary.LittleEndian.PutUint64(b, uint64(*s))
	return 8, nil
}

func testProxyChain(scheme base.ProxyScheme) base.ProxyChain {
	return base.NewProxyChain([]base.ProxyServer{
		base.NewProxyServer(scheme, base.HostPortPair{Host: "proxy.test", Port: 8443}),
	})
}

func newTestHeaders() *preambleGetter {
	var session http.NetworkSession
	session.Chain = testProxyChain(base.SchemeHTTPS)
	return newPreambleGetter(context.Background(), &session, base.CreateTransient(), nil)
}

func TestPaddingWriteRead(t *testing.T) {
	for _, limit := range []int{0, 1, 17, 255, 1000} {
		raw := &captureSocket{limit: limit}
		conn := inlinePaddingSocket(raw, paddingVariant1, serverSide)
		source := sequenceReader(123)
		conn.entropy = &source
		var expected []byte
		for i, size := range []int{1, 13, 99, 100, 200, 201, 1023, 1024, 123, 4096, 65536} {
			b := bytes.Repeat([]byte{byte(i + 1)}, size)
			expected = append(expected, b...)
			start := raw.data.Len()
			n, err := push(conn.writeInline, b)
			if n != size || err != nil {
				t.Fatal(n, err)
			}
			framed := raw.data.Bytes()[start:]
			if i >= 8 {
				if !bytes.Equal(framed, b) {
					t.Fatalf("frame %d: raw data mismatch", i)
				}
				continue
			}
			if int(binary.BigEndian.Uint16(framed)) != size || int(framed[2])+size+3 != len(framed) || !bytes.Equal(framed[3:3+size], b) {
				t.Fatalf("frame %d: invalid length or data", i)
			}
			if size < 100 && len(framed) < 258 {
				t.Errorf("small frame %d too short", i)
			}
		}
		for _, stride := range []int{1, 2, 3, 17, 137, 1024, 65536} {
			peer := inlinePaddingSocket(&captureSocket{reads: bytes.NewReader(raw.data.Bytes())}, paddingVariant1, clientSide)
			var got bytes.Buffer
			b := make([]byte, stride)
			for {
				n, err := peer.Read(b, nil)
				got.Write(b[:n])
				if err == io.EOF {
					break
				}
				if n == 0 || err != nil {
					t.Fatal(n, err)
				}
			}
			if !bytes.Equal(got.Bytes(), expected) || peer.framer.numReadFrames != 8 {
				t.Fatal(limit, stride, got.Len(), len(expected))
			}
		}
	}
}

func TestPaddingPartialWrite(t *testing.T) {
	for _, synchronous := range []bool{false, true} {
		wire := &captureSocket{limit: 7, err: os.ErrDeadlineExceeded}
		runner := testutil.NewTaskRunner()
		t.Cleanup(runner.Close)
		transport := &base.HostStream{Conn: wire, Runner: runner}
		if synchronous {
			transport.Conn = inlineStream{wire}
		}
		c := newPaddingSocket(transport, paddingVariant1, serverSide)
		n, err := testutil.Await(runner, func(done func(int, error)) (int, error) {
			return c.Write([]byte("12345678"), done)
		})
		if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) || wire.closed {
			t.Fatal(synchronous, n, err, wire)
		}
		// The host accepted the header and four bytes of payload. The
		// failed frame must not be reported as a successful short write.
		if wire.data.Len() != 7 || string(wire.data.Bytes()[frameHeaderSize:]) != "1234" || len(wire.writes) != 1 {
			t.Fatalf("partial frame %x, writes %v", wire.data.Bytes(), wire.writes)
		}
		if c.writeUserPayloadLen != 0 || c.writeBuf.BytesRemaining() != 0 || c.writeCallback != nil {
			t.Fatal("failed frame retained after the write returned")
		}
	}
}

func TestPaddingFramerState(t *testing.T) {
	f := paddingFramer{maxReadFrames: 1}
	input := []byte{0, 1, 0, 'x'}
	if n := f.read(input, input); n != 1 || input[0] != 'x' || f.state != padding || f.numReadFrames != 0 {
		t.Fatal(f)
	}
	data := []byte("raw")
	if n := f.read(data, data); n != 3 || string(data) != "raw" || f.numReadFrames != 1 {
		t.Fatal(f)
	}
	b := make([]byte, 65536)
	if n, m := f.write(make([]byte, 65536), 255, b); n != 65536 || m != 65278 || binary.BigEndian.Uint16(b) != 65278 {
		t.Fatal(n, m)
	}
}

func TestPaddingRequest(t *testing.T) {
	var extra http.RequestHeaders
	extra.AddHeadersFromString("X-A: v\r\npadding-type-request: 7")
	chain := testProxyChain(base.SchemeHTTPS)
	d := newProxyDelegate(extra, []paddingType{paddingVariant1, paddingNone})
	var seed [16]byte
	binary.LittleEndian.PutUint64(seed[:], 16)
	binary.LittleEndian.PutUint64(seed[8:], 0xfedcba9876543210)
	d.entropy = bytes.NewReader(seed[:])
	h, err := d.OnBeforeTunnelRequest(chain, 0)
	if err != nil || len(h) != 3 || h[1].Name != "X-A" || h[2].Value != "1, 0" {
		t.Fatal(h, err)
	}
	if h[0].Value != "!\"#$&'()*+,;<>?@"+strings.Repeat("X", 16) {
		t.Errorf("%q", h[0].Value)
	}
	if err := d.OnTunnelHeadersReceived(chain, 0, &http.ResponseHeaders{}); err != nil {
		t.Fatal(err)
	}
	d.entropy = bytes.NewReader(seed[:])
	h, err = d.OnBeforeTunnelRequest(chain, 0)
	if err != nil || h[1].Name != "fastopen" {
		t.Fatal(h, err)
	}
	if _, known := d.getProxyChainPaddingType(testProxyChain(base.SchemeHTTP)); known {
		t.Fatal("negotiation crossed proxy schemes")
	}
	d.setPreambleRequestHeaders(chain.Last(), 1, h)
	var got http.RequestHeaders
	d.OnBeforePreambleRequest(chain, 0, 1, &got)
	if got.ToString() != h.ToString() {
		t.Fatal(got)
	}
	got.SetHeader("X-A", "previous")
	before := got.ToString()
	d.OnBeforePreambleRequest(chain, 0, 2, &got)
	if got.ToString() != before {
		t.Fatal("unknown index changed the caller's headers")
	}
	d.OnBeforePreambleRequest(chain, 0, 1, &got)
	if got.ToString() != h.ToString() {
		t.Fatal("caller modified the stored headers")
	}
}

func joinWrites(sizes []int) string {
	var b strings.Builder
	for _, n := range sizes {
		b.WriteString(strconv.Itoa(n))
		b.WriteByte(',')
	}
	return b.String()
}

// Reference fixtures complete every operation inline, including short writes.
type inlineStream struct{ net.Conn }

func (s inlineStream) ReadAsync(b []byte, _ func(int, error)) (int, error)  { return s.Read(b) }
func (s inlineStream) WriteAsync(b []byte, _ func(int, error)) (int, error) { return s.Write(b) }
func (s inlineStream) CloseWriteAsync(func(int, error)) error               { return base.ERR_NOT_IMPLEMENTED }

func inlinePaddingSocket(conn net.Conn, typ paddingType, side direction) *paddingSocket {
	return newPaddingSocket(inlineStream{conn}, typ, side)
}

func (c *paddingSocket) writeInline(b []byte) (int, error) {
	return c.Write(b, nil)
}
