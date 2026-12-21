package ssl

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

func bit(b bool) int {
	if b {
		return 1
	}
	return 0
}

func checkTrace(t *testing.T, want []byte, got *bytes.Buffer) {
	t.Helper()
	if bytes.Equal(want, got.Bytes()) {
		return
	}
	a, b := strings.Split(string(want), "\n"), strings.Split(got.String(), "\n")
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			t.Fatalf("trace line %d: got %q, Chromium %q", i+1, b[i], a[i])
		}
	}
	t.Fatalf("trace lines got %d, Chromium %d", len(b), len(a))
}

// The TLS reference builder compiles SocketBIOAdapter and
// SSLClientSocketImpl from the pinned source against the same BoringSSL as
// the loopback test server. Both sides use real encrypted TLS 1.3 records.
func TestChromiumSocketReference(t *testing.T) {
	binary := filepath.Join(referenceDir(t), "socket")
	if _, err := os.Stat(binary); err != nil {
		t.Fatalf("%v; rebuild the Chromium socket helper with python -m tools verify <repo> <new-build-dir>", err)
	}
	keys := generateCertificate(t, false)
	reference, err := exec.Command(binary, keys.cert, keys.key).Output()
	if err != nil {
		if e, ok := err.(*exec.ExitError); ok {
			t.Fatalf("%v: %s", err, e.Stderr)
		}
		t.Fatal(err)
	}
	var trace bytes.Buffer
	const recordSize = 5 + 4 + 1 + 16
	sizes := []int{1, 16383, 16384, 16385, 17363, 17364, 17365, 32768, 65535, 131071}
	const readCases = 2 * (recordSize + 1)
	server := launchServer(t, keys, serverSetup{13, bssl.GroupX25519, "0x1301", "http/1.1", "coalesce", readCases + len(sizes)})
	for _, pending := range []bool{false, true} {
		for cut := 0; cut <= recordSize; cut++ {
			traceRead(t, server, keys, pending, cut, &trace)
		}
	}
	for _, n := range sizes {
		traceWrite(t, server, keys, n, &trace)
	}
	if err := server.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	limits := []int{1, 10, 11, 14, 64}
	server = launchServer(t, keys, serverSetup{13, bssl.GroupX25519, "0x1301", "http/1.1", "coalesce", 25 * len(limits)})
	for _, limit := range limits {
		for cut := 0; cut <= 24; cut++ {
			traceEOF(t, server, keys, limit, cut, &trace)
		}
	}
	if err := server.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	alerts := []byte{0, 10, 20, 22, 30, 40, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 70, 71, 80, 112, 116, 120}
	server = launchServer(t, keys, serverSetup{13, bssl.GroupX25519, "0x1301", "http/1.1", "coalesce,alert-source", len(alerts)})
	for _, alert := range alerts {
		traceAlert(t, server, keys, alert, &trace)
	}
	if err := server.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []serverSetup{
		{13, bssl.GroupX25519, "0x1301", "h2", "update", 2},
		{12, bssl.GroupX25519, "ECDHE-ECDSA-AES128-GCM-SHA256", "h2", "-", 2},
	} {
		server := launchServer(t, keys, cfg)
		for _, pending := range []bool{false, true} {
			traceProgress(t, server, keys, cfg.version, pending, &trace)
		}
		if err := server.cmd.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	checkTrace(t, reference, &trace)
}

func traceAlert(t *testing.T, s *testServer, keys serverCertificate, alert byte, trace *bytes.Buffer) {
	t.Helper()
	client := testClientContext(t, keys.roots)
	raw := &heldWriteTransport{readyTransport: &readyTransport{Conn: s.dial(t), waiting: make(chan func(error), 1)}}
	c := client.tlsConfig(raw, "proxy.example", 443, false).Conn
	if err := c.connectWithoutAutomaticPeek(); err != nil {
		t.Fatal(err)
	}
	defer c.closeForTest()
	if n, err := s.in.Write([]byte{alert}); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	first, second := readTLSRecord(t, raw), readTLSRecord(t, raw)
	if alert == 0 {
		second[len(second)-1] ^= 1
	}
	raw.finish(append(first, second...))
	var data [64]byte
	if n, err := c.Read(data[:]); n != 10 || err != nil {
		t.Fatalf("first read before alert %d: %d, %v", alert, n, err)
	}
	checkMetadata(t, data[:10], bssl.TLS13, 0x1301, bssl.GroupX25519, false, false, false, false)
	code := func(err error) int {
		t.Helper()
		var n base.NetError
		var cause *bssl.AlertError
		if !errors.As(err, &n) || !errors.As(err, &cause) {
			t.Fatalf("missing Chromium or BoringSSL error for alert %d: %v", alert, err)
		}
		if cause.Remote != (alert != 0) || cause.Remote && cause.Alert != alert || !cause.Remote && cause.Alert != bssl.SSL_AD_BAD_RECORD_MAC {
			t.Fatalf("unexpected cause for alert %d: %v", alert, cause)
		}
		return int(n)
	}
	deferred := code(c.pendingReadErr)
	_, next := c.Read(data[:])
	c.context.Runner.Call(c.postHandshakePeek)
	_, repeated := c.Read(data[:])
	fmt.Fprintf(trace, "A %d %d %d %d\n", alert, deferred, code(next), code(repeated))
	if alert == 0 {
		// A locally generated fatal alert shuts down the TLS writer. Its
		// protocol error must reach DoPayloadWrite even on a later call.
		if n, err := c.Write([]byte{1}); n != 0 || !errors.Is(err, bssl.SSL_R_PROTOCOL_IS_SHUTDOWN) || !errors.Is(err, base.ERR_SSL_PROTOCOL_ERROR) {
			t.Fatalf("write after local alert: %d, %v", n, err)
		}
	}
}

func traceProgress(t *testing.T, s *testServer, keys serverCertificate, version int, pending bool, trace *bytes.Buffer) {
	t.Helper()
	client := testClientContext(t, keys.roots)
	raw := &heldWriteTransport{readyTransport: &readyTransport{Conn: s.dial(t), waiting: make(chan func(error), 1)}}
	cfg := client.tlsConfig(raw, "proxy.example", 443, false)
	c := cfg.Conn
	sessions, insert := 0, cfg.onSession
	cfg.onSession = func(session *bssl.Session) {
		sessions++
		insert(session)
	}
	if err := c.connectWithoutAutomaticPeek(); err != nil {
		t.Fatal(err)
	}
	defer c.closeForTest()
	if c.falseStart != (version == 12) || c.tls.InFalseStart() != c.falseStart || c.referenceState().complete == c.falseStart {
		t.Fatal("incorrect early return", version)
	}
	write := func() {
		if n, err := c.Write([]byte{'q'}); n != 1 || err != nil {
			t.Fatal(n, err)
		}
	}
	if version == 12 {
		write()
	}
	raw.set(true, nil)
	var result [32]byte
	read := -1
	if pending {
		var rv error
		c.context.Runner.Call(func() {
			_, rv = c.ReadAsync(result[:], func(n int, err error) {
				if err != nil {
					t.Error(err)
				}
				read = n
			})
		})
		if rv != base.ERR_IO_PENDING {
			t.Fatal("expected pending SSL_read")
		}
	} else {
		c.context.Runner.Call(c.postHandshakePeek)
	}
	for record := 0; !c.peekComplete; record++ {
		if record >= 6 {
			t.Fatal("post-handshake data did not reach the user")
		}
		wire := readRawTLSRecord(t, raw)
		start := 0
		for _, end := range []int{1, 4, 5, len(wire) - 1, len(wire)} {
			if end <= start {
				continue
			}
			ready := waitSocketEvent(t, raw.waiting)
			raw.set(true, wire[start:end])
			ready(nil)
			c.syncEvents()
			fmt.Fprintf(trace, "P %d %d %d %d %d %d %d %d %d %d %d\n", version, bit(pending), record, wire[0],
				bit(end == len(wire)), bit(c.referenceState().complete), sessions, bit(c.peekComplete), read,
				bit(c.IsConnected()), bit(c.IsConnectedAndIdle()))
			start = end
		}
	}
	if pending {
		if read != 10 {
			t.Fatal("missing application data", read)
		}
	} else if n, err := c.Read(result[:]); n != 10 || err != nil {
		t.Fatal(n, err)
	}
	suite := uint16(0x1301)
	if version == 12 {
		suite = 0xc02b
	}
	if c.tls.InFalseStart() || c.falseStart != (version == 12) {
		t.Fatal("False Start status after handshake", version)
	}
	checkMetadata(t, result[:10], c.referenceState().version, suite, bssl.GroupX25519, false, false, false, false)
	raw.set(false, nil)
	if version == 13 {
		write()
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(c); err != nil || string(b) != "q" {
		t.Fatalf("post-handshake echo %x: %v", b, err)
	}
}

func traceEOF(t *testing.T, s *testServer, keys serverCertificate, limit, cut int, trace *bytes.Buffer) {
	t.Helper()
	client := testClientContext(t, keys.roots)
	raw := &readyTransport{Conn: s.dial(t), waiting: make(chan func(error), 1)}
	c := client.tlsConfig(raw, "proxy.example", 443, false).Conn
	if err := c.connectWithoutAutomaticPeek(); err != nil {
		t.Fatal(err)
	}
	defer c.closeForTest()
	first, second := readTLSRecord(t, raw), readTLSRecord(t, raw)
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	alert := readTLSRecord(t, raw)
	if len(alert) != 24 {
		t.Fatalf("alert length %d", len(alert))
	}
	raw.finish(bytes.Join([][]byte{first, second, alert[:cut]}, nil))
	var data [64]byte
	total, eof := 0, 0
	for i := 0; eof < 2; i++ {
		if i >= 5 {
			t.Fatal("repeated EOF not reported")
		}
		out := data[total:]
		if i == 0 {
			out = out[:limit]
		}
		n, err := c.Read(out)
		if err == io.EOF {
			eof++
		} else if err != nil || n == 0 {
			t.Fatalf("limit=%d cut=%d read=%d returned %d %v", limit, cut, i, n, err)
		}
		total += n
		if i == 0 {
			c.context.Runner.Call(c.postHandshakePeek)
		}
		if c.pendingReadErr != nil && c.pendingReadErr != io.EOF {
			t.Fatal(c.pendingReadErr)
		}
		fmt.Fprintf(trace, "EOF %d %d %d %d %d %d %d %d %d\n", limit, cut, i, n,
			bit(c.pendingReadErr == nil), bit(c.bio.hasPendingReadData()), bit(c.peekComplete),
			bit(c.IsConnected()), bit(c.IsConnectedAndIdle()))
	}
	checkMetadata(t, data[:10], bssl.TLS13, 0x1301, bssl.GroupX25519, false, false, false, false)
	if total != 14 || string(data[10:14]) != "next" {
		t.Fatalf("short read lost payload %x", data[:total])
	}
}

func traceRead(t *testing.T, s *testServer, keys serverCertificate, pending bool, cut int, trace *bytes.Buffer) {
	t.Helper()
	client := testClientContext(t, keys.roots)
	raw := &readyTransport{Conn: s.dial(t), waiting: make(chan func(error), 1)}
	c := client.tlsConfig(raw, "proxy.example", 443, false).Conn
	if err := c.connectWithoutAutomaticPeek(); err != nil {
		t.Fatal(err)
	}
	defer c.closeForTest()
	first, second := readTLSRecord(t, raw), readTLSRecord(t, raw)
	first = append(first, second[:cut]...)
	raw.set(true, nil)
	var b [64]byte
	var n int
	var err error
	if pending {
		// Execute the first Read to its ERR_IO_PENDING boundary, then
		// resume it from the underlying StreamSocket's notification.
		var rv error
		c.context.Runner.Call(func() {
			_, rv = c.ReadAsync(b[:], func(got int, rv error) { n, err = got, rv })
		})
		if rv != base.ERR_IO_PENDING {
			t.Fatal("first read did not block")
		}
		notify := waitSocketEvent(t, raw.waiting)
		raw.set(true, first)
		notify(nil)
		c.syncEvents()
	} else {
		raw.set(true, first)
		n, err = c.Read(b[:])
	}
	if err != nil || n < 10 {
		t.Fatalf("pending=%v cut=%d first=%d %v", pending, cut, n, err)
	}
	afterFirst := c.peekComplete
	c.context.Runner.Call(c.postHandshakePeek)
	if cut < len(second) {
		raw.set(true, second[cut:])
		select {
		case notify := <-raw.waiting:
			notify(nil)
			c.syncEvents()
		default:
		}
	}
	left := c.bio.hasPendingReadData() || len(raw.data) > 0
	peekDone := c.peekComplete
	connected, idle := c.IsConnected(), c.IsConnectedAndIdle()
	last := 0
	if n != 14 {
		if n != 10 {
			t.Fatalf("unexpected first payload size %d", n)
		}
		last, err = c.Read(b[n:])
		if err != nil || last != 4 {
			t.Fatalf("pending=%v cut=%d last=%d %v", pending, cut, last, err)
		}
	}
	checkMetadata(t, b[:10], bssl.TLS13, 0x1301, bssl.GroupX25519, false, false, false, false)
	if string(b[10:14]) != "next" {
		t.Fatalf("payload %x", b[:14])
	}
	fmt.Fprintf(trace, "%d %d %d %d %d %d %d %d %d\n", bit(pending), cut, n, bit(afterFirst), bit(peekDone), bit(left), last,
		bit(connected), bit(idle))
	raw.set(false, nil)
	select {
	case notify := <-raw.waiting:
		notify(nil)
		c.syncEvents()
	default:
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(b[:]); err != io.EOF {
		t.Fatal(err)
	}
}

type traceWriter struct {
	net.Conn
	control bool
	pending pendingSocketWrite
}

func (w *traceWriter) WriteAsync(p []byte, complete func(int, error)) (int, error) {
	if !w.control {
		return w.Conn.Write(p)
	}
	if w.pending.data != nil {
		return 0, io.ErrShortWrite
	}
	w.pending = pendingSocketWrite{p, complete}
	return 0, nil
}

func traceWrite(t *testing.T, s *testServer, keys serverCertificate, n int, trace *bytes.Buffer) {
	t.Helper()
	client := testClientContext(t, keys.roots)
	raw := &traceWriter{Conn: s.dial(t)}
	c := client.tlsConfig(raw, "proxy.example", 443, false).Conn
	if err := c.connectWithoutAutomaticPeek(); err != nil {
		t.Fatal(err)
	}
	defer c.closeForTest()
	c.context.Runner.Call(c.postHandshakePeek)
	var head [14]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte{0x33}, n)
	raw.control = true
	var written int
	var writeErr error
	c.context.Runner.Call(func() {
		written, writeErr = c.WriteAsync(data, func(n int, err error) { written, writeErr = n, err })
	})
	for i := 0; ; i++ {
		report := written
		if writeErr == base.ERR_IO_PENDING {
			report = -1
		} else if writeErr != nil {
			t.Fatal(writeErr)
		}

		p := raw.pending
		fmt.Fprintf(trace, "%d %d %d %d %d %d %d\n", n, i, report, c.bio.writeUsed, len(p.data),
			bit(c.IsConnected()), bit(c.IsConnectedAndIdle()))
		if p.data == nil {
			break
		}
		step := 1 + (i*12757+8491)%defaultOpenSSLBufferSize
		if step > len(p.data) {
			step = len(p.data)
		}
		if m, err := raw.Conn.Write(p.data[:step]); err != nil || m != step {
			t.Fatal(m, err)
		}
		raw.pending = pendingSocketWrite{}
		p.complete(step, nil)
		c.syncEvents()
	}
	if writeErr != nil || written != n {
		t.Fatalf("unreported write %d of %d", written, n)
	}
	raw.control = false
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if echo, err := io.ReadAll(c); err != nil || !bytes.Equal(echo, data) {
		t.Fatalf("echo %d of %d, %v", len(echo), n, err)
	}
}
