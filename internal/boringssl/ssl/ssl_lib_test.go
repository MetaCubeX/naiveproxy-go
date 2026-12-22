package ssl

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// Only test fixtures combine SSL_CTX defaults with individual SSL options.
type testOptions struct {
	Config
	Now                                                    func() time.Time
	NewSessionCallback                                     func(*Conn, *Session)
	CertCompression                                        []CertCompression
	SessionTimeout                                         uint32
	ServerName                                             string
	GreaseEnabled, GreaseSigAlgs, ReverifyOnResume         bool
	LegacyServerConnect, EnableFalseStart, EnableEarlyData bool
}

func testClientConnection(config *testOptions, transport net.Conn, quic QUICMethod) *Conn {
	c, err := newTestClientWithOptions(config, quic)
	if err != nil {
		panic(err)
	}
	c.transport = transport
	c.SetConnectState()
	return c
}

func TestSSLErrorDescriptionsAndReasons(t *testing.T) {
	for _, tc := range []struct {
		value       error
		code        error
		description string
	}{
		{ErrWantRead, sslError(2), "WANT_READ"},
		{ErrWantWrite, sslError(3), "WANT_WRITE"},
		{ErrWantX509Lookup, sslError(4), "WANT_X509_LOOKUP"},
		{ErrEarlyDataRejected, sslError(15), "EARLY_DATA_REJECTED"},
		{ErrWantCertificateVerify, sslError(16), "WANT_CERTIFICATE_VERIFY"},
		{ErrWantRenegotiate, sslError(19), "WANT_RENEGOTIATE"},
		{Reason(4), Reason(4), "RSA_LIB"},
		{Reason(16), Reason(16), "SSL_LIB"},
		{Reason(34), Reason(34), "USER_LIB"},
		{Reason(100), Reason(100), "APP_DATA_IN_HANDSHAKE"},
		{ERR_R_INTERNAL_ERROR, Reason(68), "INTERNAL_ERROR"},
		{ERR_R_OVERFLOW, Reason(69), "OVERFLOW"},
		{SSL_R_BAD_ECC_CERT, Reason(107), "BAD_ECC_CERT"},
		{SSL_R_CERTIFICATE_VERIFY_FAILED, Reason(125), "CERTIFICATE_VERIFY_FAILED"},
		{SSL_R_CERT_CB_ERROR, Reason(126), "CERT_CB_ERROR"},
		{SSL_R_CONNECTION_TYPE_NOT_SET, Reason(134), "CONNECTION_TYPE_NOT_SET"},
		{SSL_R_SSL_HANDSHAKE_FAILURE, Reason(215), "SSL_HANDSHAKE_FAILURE"},
		{SSL_R_UNINITIALIZED, Reason(226), "UNINITIALIZED"},
		{SSL_R_DUPLICATE_GROUP, Reason(330), "DUPLICATE_GROUP"},
		{SSL_R_UNSUPPORTED_ELLIPTIC_CURVE, Reason(239), "UNSUPPORTED_ELLIPTIC_CURVE"},
		{Reason(SSL_AD_REASON_OFFSET + int(SSL_AD_HANDSHAKE_FAILURE)), Reason(1040), "SSLV3_ALERT_HANDSHAKE_FAILURE"},
		{SSL_R_BAD_WRITE_RETRY, Reason(118), "BAD_WRITE_RETRY"},
		{SSL_R_CERT_LENGTH_MISMATCH, Reason(127), "CERT_LENGTH_MISMATCH"},
		{SSL_R_DECODE_ERROR, Reason(137), "DECODE_ERROR"},
		{SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO, Reason(154), "HANDSHAKE_FAILURE_ON_CLIENT_HELLO"},
		{SSL_R_UNSUPPORTED_PROTOCOL, Reason(240), "UNSUPPORTED_PROTOCOL"},
		{SSL_R_WRONG_CERTIFICATE_TYPE, Reason(241), "WRONG_CERTIFICATE_TYPE"},
		{SSL_R_CANNOT_PARSE_LEAF_CERT, Reason(272), "CANNOT_PARSE_LEAF_CERT"},
		{SSL_R_SERVER_CERT_CHANGED, Reason(273), "SERVER_CERT_CHANGED"},
		{SSL_R_WRONG_VERSION_ON_EARLY_DATA, Reason(278), "WRONG_VERSION_ON_EARLY_DATA"},
		{SSL_R_TLS13_DOWNGRADE, Reason(297), "TLS13_DOWNGRADE"},
		{SSL_R_KEY_USAGE_BIT_INCORRECT, Reason(302), "KEY_USAGE_BIT_INCORRECT"},
	} {
		if !errors.Is(tc.value, tc.code) || tc.value.Error() != tc.description {
			t.Errorf("%T(%d) = %q, want %d %q", tc.value, tc.value, tc.value, tc.code, tc.description)
		}
	}
	if errors.Is(ErrWantRead, Reason(ErrWantRead)) || sslError(-1).Error() != "" || Reason(-1).Error() != "" {
		t.Fatal("unexpected error lookup")
	}
}

func TestHelloRequestPending(t *testing.T) {
	for _, mode := range []RenegotiateMode{RenegotiateNever, RenegotiateExplicit} {
		c := recordConn(t, 0xc02f)
		var wire bytes.Buffer
		c.transport = &wire
		c.SetRenegotiateMode(mode)
		msg := handshakeMessage(mtHelloRequest)
		if !c.appendHandshakeData(joined(msg, msg)) {
			t.Fatal("failed to buffer HelloRequest")
		}
		_, peekErr := c.Peek(make([]byte, 1))
		size := wire.Len()
		n, readErr := c.Read(make([]byte, 1))
		if n != 0 || readErr != peekErr || wire.Len() != size || !c.renegotiatePending {
			t.Fatalf("mode %d: peek %v, read %d %v, writes %d to %d", mode, peekErr, n, readErr, size, wire.Len())
		}
		if mode == RenegotiateExplicit {
			if peekErr != ErrWantRenegotiate || c.hasMessage || !bytes.Equal(c.hsBuf, msg) ||
				c.readShutdown != shutdownNone || c.writeShutdown != shutdownNone || size != 0 {
				t.Fatalf("explicit request did not pause after the first message: %v", peekErr)
			}
		} else {
			expectAlert(t, peekErr, SSL_AD_NO_RENEGOTIATION)
			if !errors.Is(peekErr, SSL_R_NO_RENEGOTIATION) || !c.hasMessage || !bytes.Equal(c.hsBuf, joined(msg, msg)) ||
				c.readShutdown != shutdownError || c.writeShutdown != shutdownError || size == 0 {
				t.Fatal("rejected request lost the saved error or the current message")
			}
		}
	}
}

func TestPackedReason(t *testing.T) {
	packed := errPack(1<<8|ERR_LIB_SSL, 1<<12|107)
	if packed != 0x1000006b || errGetLib(packed) != ERR_LIB_SSL || errGetReason(packed) != 107 {
		t.Fatalf("packed SSL reason: %#x", packed)
	}
	if errReasonSymbolName(errPack(ERR_LIB_SYS, uint32(ERR_R_INTERNAL_ERROR))) != "" {
		t.Fatal("system error has a reason symbol")
	}
	for _, code := range []Reason{-1, 0, 35, 64, 70, 99, 2048, 4095, 4096 + 107} {
		if s := code.Error(); s != "" {
			t.Errorf("unexpected symbol for reason %d: %q", code, s)
		}
	}
}

func TestReasonTable(t *testing.T) {
	for i, value := range sslReasonValues {
		if value>>26 != ERR_LIB_SSL || i > 0 && errStringCmp(sslReasonValues[i-1], value) >= 0 {
			t.Fatalf("unordered reason entry %d: %x", i, value)
		}
		reason := Reason(value >> 15 & 0x7ff)
		want := strings.SplitN(sslReasonStringData[value&0x7fff:], "\x00", 2)[0]
		if got := reason.Error(); got == "" || got != want {
			t.Fatalf("lookup %d: %q, want %q", reason, got, want)
		}
	}
	for _, tc := range [][2]uint32{{1<<6 | ERR_LIB_SSL, 107}, {ERR_LIB_SSL, 1<<11 | 107}, {0, 107}} {
		if v := errStringLookup(tc[0], tc[1], sslReasonValues[:], sslReasonStringData); v != "" {
			t.Fatalf("lookup %v returned %q", tc, v)
		}
	}
}

func TestSetGroupIDsAndClientKeyShares(t *testing.T) {
	var cfg Config
	groups := []uint16{GroupX25519, GroupP256, GroupP384}
	shares := []uint16{GroupX25519, GroupP384}
	if cfg.SetGroupIDs(groups) != nil || cfg.SetClientKeyShares(shares) != nil {
		t.Fatal("valid ordered subsequence rejected")
	}
	groups[0], shares[0] = 0, 0
	if cfg.Groups[0] != GroupX25519 || cfg.KeyShares[0] != GroupX25519 {
		t.Fatal("borrowed support list")
	}
	if cfg.SetGroupIDs([]uint16{GroupX25519, GroupX25519}) != SSL_R_DUPLICATE_GROUP ||
		cfg.SetClientKeyShares([]uint16{GroupP256, GroupX25519}) == nil ||
		len(cfg.Groups) != 3 || len(cfg.KeyShares) != 2 {
		t.Fatal("rejected list changed the previous selection")
	}
	if cfg.SetGroupIDs([]uint16{GroupX25519, GroupP384}) != nil || len(cfg.KeyShares) != 2 {
		t.Fatal("still-valid shares cleared")
	}
	if cfg.SetGroupIDs([]uint16{GroupP384, GroupX25519}) != nil || cfg.KeyShares != nil {
		t.Fatal("invalidated selection survived group reordering")
	}
	if cfg.SetClientKeyShares(nil) != nil || cfg.SetGroupIDs(nil) != nil || cfg.KeyShares == nil ||
		len(cfg.KeyShares) != 0 || len(cfg.Groups) != len(DefaultSupportedGroupIDs()) {
		t.Fatal("explicit empty selection or default groups lost")
	}
}

func TestSetTLSExtHostName(t *testing.T) {
	var cfg Conn
	maxName := strings.Repeat("a", 255)
	for _, invalid := range []string{"", maxName + "a", "proxy\x00.test"} {
		if cfg.SetTLSExtHostName(maxName) != nil || cfg.ServerName() != maxName {
			t.Fatal("maximum-length SNI rejected")
		}
		if cfg.SetTLSExtHostName(invalid) != SSL_R_SSL3_EXT_INVALID_SERVERNAME || cfg.ServerName() != "" {
			t.Fatalf("invalid SNI did not reset the old name: %q", invalid)
		}
	}
}

func TestSetRequestedTrustAnchors(t *testing.T) {
	var cfg Config
	ids := []byte{1, 7, 2, 3, 4}
	if cfg.SetRequestedTrustAnchors(ids) != nil {
		t.Fatal("valid trust anchor IDs rejected")
	}
	saved := bytes.Clone(ids)
	ids[1] = 0
	for _, invalid := range [][]byte{{0}, {1}, {1, 7, 2, 8}} {
		if cfg.SetRequestedTrustAnchors(invalid) != SSL_R_INVALID_TRUST_ANCHOR_LIST || !bytes.Equal(cfg.RequestedTrustAnchors, saved) {
			t.Fatalf("bad IDs accepted or original value changed: %x", invalid)
		}
	}
	for _, empty := range [][]byte{nil, {}} {
		if cfg.SetRequestedTrustAnchors(empty) != nil || cfg.RequestedTrustAnchors == nil || len(cfg.RequestedTrustAnchors) != 0 {
			t.Fatal("explicit empty trust anchor extension lost")
		}
	}
}

// Force a timeout after an exact number of bytes, including inside a record
// header or ciphertext. Subsequent calls succeed without touching the timer.
type timeoutConn struct {
	net.Conn
	buf  bytes.Buffer
	stop int
}

func (c *timeoutConn) transfer(p []byte, f func([]byte) (int, error)) (int, error) {
	timeout := c.stop >= 0 && c.stop < len(p)
	if timeout {
		p = p[:c.stop]
	}
	n, err := f(p)
	if err != nil {
		return n, err
	}
	if timeout {
		c.stop = -1
		return n, os.ErrDeadlineExceeded
	}
	if c.stop >= 0 {
		c.stop -= n
	}
	return n, nil
}

func (c *timeoutConn) Read(p []byte) (int, error)  { return c.transfer(p, c.buf.Read) }
func (c *timeoutConn) Write(p []byte) (int, error) { return c.transfer(p, c.buf.Write) }

func TestReadStartsHandshake(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var out bytes.Buffer
	bio := &boundedBIO{out: &out, credit: 1}
	c, err := newTestClient(ctx, bio, &testOptions{ServerName: "proxy.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Abort()
	if n, err := c.Read(nil); n != 0 || err != ErrWantWrite || !bytes.Equal(out.Bytes(), []byte{recordHandshake}) {
		t.Errorf("zero-length SSL_read = %d, %v, first record %x", n, err, out.Bytes())
	}
	cancel()
	bio.credit = 4
	if n, err := c.Read(make([]byte, 1)); n != 0 || err != context.Canceled || out.Len() != 1 {
		t.Fatalf("read after cancellation = %d, %v, header %x", n, err, out.Bytes())
	}
}

func TestWriteStartsHandshake(t *testing.T) {
	var out bytes.Buffer
	bio := &boundedBIO{out: &out, credit: 1}
	conn, err := newTestClient(context.Background(), bio, &testOptions{ServerName: "proxy.test"})
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("application data")
	n, err := conn.Write(payload)
	if n != 0 || err != ErrWantWrite || !bytes.Equal(out.Bytes(), []byte{recordHandshake}) {
		t.Fatalf("Write before handshake = %d, %v, first record %x", n, err, out.Bytes())
	}
	bio.credit = 4
	n, err = conn.Write(payload)
	if n != 0 || err != ErrWantWrite || out.Len() != recordHeaderLength || len(conn.pendingWrite) != 0 {
		t.Fatalf("retry while sending ClientHello = %d, %v, header %x", n, err, out.Bytes())
	}
	conn.Abort()
	if conn.pendingFlight != nil || conn.pendingFlightOffset != 0 || conn.pendingHSData != nil {
		t.Fatal("Abort retained the partial ClientHello")
	}
}

func TestEarlyDataWriteLimit(t *testing.T) {
	bio := &fragmentedBIO{Conn: &boundedBIO{out: io.Discard, credit: 65536}}
	c := testClientConnection(earlyConfig(), bio, nil)
	defer c.Abort()
	c.SetBIO(context.Background(), bio)
	s := testPSK()
	s.isQUIC = false
	s.ticketMaxEarlyData = 7
	c.SetSession(s)

	payload := []byte("early data")
	for i := 0; i < 2; i++ {
		if n, err := c.Write(payload); n != 0 || err != ErrWantRead {
			t.Fatalf("write %d: got %d, %v, want to finish the handshake", i, n, err)
		}
		if c.canWrite() || c.unreportedBytesWritten != 7 || c.writeSequence != 1 {
			t.Fatalf("write %d: can write=%v, unreported=%d, sequence=%d", i, c.canWrite(), c.unreportedBytesWritten, c.writeSequence)
		}
	}
}

func TestAbortWhileWriteNeedsHandshakeRead(t *testing.T) {
	bio := &fragmentedBIO{Conn: &boundedBIO{out: io.Discard, credit: 65536}}
	conn, err := newTestClient(context.Background(), bio, &testOptions{ServerName: "proxy.test"})
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("application data")
	if n, err := conn.Write(payload); n != 0 || err != ErrWantRead {
		t.Fatalf("waiting for ServerHello = %d, %v", n, err)
	}
	conn.Abort()
	if conn.config != nil || conn.hs != nil || conn.hsBuf != nil || conn.transport != nil {
		t.Fatal("aborted handshake retained its configuration, state or BIO")
	}
	if err := conn.Handshake(); err != net.ErrClosed {
		t.Fatalf("handshake after abort: %v", err)
	}
	if n, err := conn.Write(payload); n != 0 || err != SSL_R_PROTOCOL_IS_SHUTDOWN {
		t.Fatalf("write after abort = %d, %v", n, err)
	}
}

func TestReadDeadlineRetry(t *testing.T) {
	for _, stop := range []int{0, 1, 4, 5, 6, 20, 38} {
		c := recordConn(t, 0x1301)
		transport := &timeoutConn{stop: stop}
		c.transport = transport
		data := bytes.Repeat([]byte{0x56}, 17)
		b := sealForTest(t, c, recordApplicationData, data)
		transport.buf.Write(b)
		buf := make([]byte, len(data))
		if n, err := c.Read(buf); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) || len(c.readBuffer.data) != stop || c.readSequence != 0 {
			t.Fatalf("read stop=%d n=%d err=%v saved=%d", stop, n, err, len(c.readBuffer.data))
		}
		if n, err := c.Read(buf); err != nil || n != len(buf) || !bytes.Equal(data, buf) || c.readSequence != 1 {
			t.Fatalf("retry stop=%d n=%d err=%v", stop, n, err)
		}
		transport.buf.Write(b[:7])
		if _, err := c.Read(buf); err != io.ErrUnexpectedEOF {
			t.Fatalf("truncated record: %v", err)
		}
		transport.buf.Write(b)
		if _, err := c.Read(buf); err != io.ErrUnexpectedEOF {
			t.Fatal("lost permanent read error")
		}
	}
}

// SSL_write without SSL_MODE_ENABLE_PARTIAL_WRITE reports the entire
// plaintext only once. An unsuccessful BIO_write leaves the same input
// and the sealed suffix pending, including on a deadline error.
func TestWriteDeadlineRetry(t *testing.T) {
	const wireLen = maxPlainLength + recordHeaderLength + 1 + 16
	for _, stop := range []int{0, 1, 4, 5, 6, 20, wireLen - 1, wireLen, wireLen + 7, wireLen*2 + 3} {
		buf := bytes.Repeat([]byte{0x73}, 2*maxPlainLength+7)
		c := recordConn(t, 0x1301)
		transport := &timeoutConn{stop: stop}
		c.transport = transport
		for _, sent := range []int{stop, stop + 1} {
			n, err := c.Write(buf)
			prefix := sent / wireLen * maxPlainLength
			if n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) || transport.buf.Len() != sent ||
				c.unreportedBytesWritten != prefix || len(c.pendingWrite) == 0 || &c.pendingWrite[0] != &buf[prefix] {
				t.Fatalf("stop=%d n=%d err=%v sent=%d prefix=%d", sent, n, err, transport.buf.Len(), c.unreportedBytesWritten)
			}
			if err := c.CloseWrite(); !errors.Is(err, SSL_R_BAD_WRITE_RETRY) {
				t.Fatal(err)
			}
			if _, err := c.Write(bytes.Clone(buf)); err != SSL_R_BAD_WRITE_RETRY {
				t.Fatalf("changed buffer during retry: %v", err)
			}
			if _, err := c.Write(buf[:prefix+1]); err != SSL_R_BAD_WRITE_RETRY {
				t.Fatalf("shorter retry: %v", err)
			}
			if transport.buf.Len() != sent {
				t.Fatal("rejected retry wrote to transport")
			}
			transport.stop = 1
		}
		transport.stop = -1
		if wrote, err := c.Write(buf); err != nil || wrote != len(buf) || c.writeSequence != 3 || c.unreportedBytesWritten != 0 {
			t.Fatalf("stop=%d retry n=%d seq=%d err=%v", stop, wrote, c.writeSequence, err)
		}
		got := make([]byte, len(buf))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, buf) || transport.buf.Len() != 0 {
			t.Fatalf("stop=%d roundtrip: %v surplus=%d", stop, err, transport.buf.Len())
		}
	}
}

func TestCloseWriteRetry(t *testing.T) {
	c := recordConn(t, 0x1301)
	transport := &timeoutConn{stop: 8}
	c.transport = transport
	if err := c.CloseWrite(); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte{1}); err != SSL_R_PROTOCOL_IS_SHUTDOWN {
		t.Fatalf("write after shutdown: %v", err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil || c.writeSequence != 1 {
		t.Fatalf("not idempotent: %v seq=%d", err, c.writeSequence)
	}
	if _, err := c.Read(make([]byte, 1)); err != io.EOF || c.readShutdown != shutdownCloseNotify || transport.buf.Len() != 0 {
		t.Fatalf("close_notify: %v", err)
	}
}

func TestShutdown(t *testing.T) {
	c := recordConn(t, 0x1301)
	transport := &timeoutConn{stop: -1}
	c.transport = transport
	if _, err := c.Write([]byte("last")); err != nil {
		t.Fatal(err)
	}
	if done, err := c.shutdown(); done || err != nil || c.readSequence != 0 {
		t.Fatal("first call must only send close_notify", done, err, c.readSequence)
	}
	if err := c.CloseWrite(); err != nil || c.readSequence != 0 {
		t.Fatal("half-close consumed input", err, c.readSequence)
	}
	if done, err := c.shutdown(); done || err != SSL_R_APPLICATION_DATA_ON_SHUTDOWN {
		t.Fatal("missing application data error", done, err)
	}
	var out [4]byte
	if n, err := c.Read(out[:]); n != 4 || err != nil || string(out[:]) != "last" {
		t.Fatal("shutdown discarded pending data", n, err, out)
	}
	transport.stop = 2
	if done, err := c.shutdown(); done || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("partial alert", done, err)
	}
	for i := 0; i < 2; i++ {
		if done, err := c.shutdown(); !done || err != nil || c.readSequence != 2 || c.writeSequence != 2 {
			t.Fatal("finish shutdown", done, err, c.readSequence, c.writeSequence)
		}
	}
}

func TestShutdownPeerFirst(t *testing.T) {
	c := recordConn(t, 0x1301)
	peer := recordConn(t, 0x1301)
	transport := &timeoutConn{stop: -1}
	c.transport, peer.transport = transport, transport
	if err := peer.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal(err)
	}
	transport.stop = 1
	if done, err := c.shutdown(); done || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("partial local alert", done, err)
	}
	if done, err := c.shutdown(); !done || err != nil || c.writeSequence != 1 {
		t.Fatal("retry local alert", done, err, c.writeSequence)
	}
	if done, err := peer.shutdown(); !done || err != nil || transport.buf.Len() != 0 {
		t.Fatal("peer shutdown", done, err)
	}
}

type observedConn struct {
	net.Conn
	reading, writing chan struct{}
	noDeadline       bool
}

func (c *observedConn) Read(p []byte) (int, error) {
	select {
	case c.reading <- struct{}{}:
	default:
	}
	return c.Conn.Read(p)
}

func (c *observedConn) Write(p []byte) (int, error) {
	select {
	case c.writing <- struct{}{}:
	default:
	}
	return c.Conn.Write(p)
}

func (c *observedConn) SetDeadline(t time.Time) error {
	if c.noDeadline {
		return errors.New("deadlines unavailable")
	}
	return c.Conn.SetDeadline(t)
}

func observedPipe(t *testing.T) (*observedConn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	return &observedConn{Conn: a, reading: make(chan struct{}, 1), writing: make(chan struct{}, 1)}, b
}

func awaitIO[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case result := <-ch:
		return result
	case <-time.After(3 * time.Second):
		t.Fatal("TLS I/O remained blocked")
	}
	var zero T
	return zero
}

func TestHandshakeAfterCompletionDuringRead(t *testing.T) {
	c := recordConn(t, 0x1301)
	c.transport = &fragmentedBIO{input: []byte{recordApplicationData}}
	if _, err := c.Read(make([]byte, 1)); err != ErrWantRead {
		t.Fatal(err)
	}
	if err := c.Handshake(); err != nil || len(c.readBuffer.data) != 1 {
		t.Fatal("handshake disturbed the pending record", err)
	}
}

func TestCancelHandshake(t *testing.T) {
	for _, duringRead := range []bool{false, true} {
		for _, noDeadline := range []bool{false, true} {
			t.Run(fmt.Sprintf("reading=%v/noDeadline=%v", duringRead, noDeadline), func(t *testing.T) {
				a, b := observedPipe(t)
				a.noDeadline = noDeadline
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				result := make(chan error, 1)
				go func() { _, err := testClientHandshake(ctx, a, &testOptions{}); result <- err }()
				awaitIO(t, a.writing)
				if duringRead {
					if _, err := b.Read(make([]byte, maxEncryptedLength+recordHeaderLength)); err != nil {
						t.Fatal(err)
					}
					awaitIO(t, a.reading)
				}
				cancel()
				if err := awaitIO(t, result); !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
				if _, err := testClientHandshake(ctx, a, &testOptions{}); !errors.Is(err, context.Canceled) {
					t.Fatal("already cancelled context", err)
				}
			})
		}
	}
}

func TestAbortPendingPeekAndWrite(t *testing.T) {
	c := recordConn(t, 0x1301)
	c.transport = &fragmentedBIO{Conn: &boundedBIO{}, input: []byte{recordApplicationData}}
	if _, err := c.Peek(make([]byte, 1)); err != ErrWantRead {
		t.Fatal(err)
	}
	if _, err := c.Write(make([]byte, maxPlainLength*2)); err != ErrWantWrite {
		t.Fatal(err)
	}
	if _, err := c.Read(make([]byte, 1)); err != ErrWantRead {
		t.Fatal(err)
	}
	c.Abort()
	if c.readBuffer.storage != nil || c.writeBuffer.storage != nil || c.pendingWrite != nil {
		t.Fatal("Abort retained a pending record")
	}
	if _, err := c.Write([]byte("x")); err != SSL_R_PROTOCOL_IS_SHUTDOWN {
		t.Fatalf("write after Abort: %v", err)
	}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read after Abort: %v", err)
	}
}

func TestKeyUpdateDuringBlockedWrite(t *testing.T) {
	client, peer := recordConn(t, 0x1301), recordConn(t, 0x1301)
	var clientWire, peerWire bytes.Buffer
	out := &boundedBIO{out: &clientWire, credit: recordHeaderLength}
	bio := &fragmentedBIO{Conn: out}
	client.transport, peer.transport = bio, &peerWire

	// Let BIO_write accept only the header of the first record. A read
	// can now process KeyUpdate before SSL_write resumes with the same data.
	payload := bytes.Repeat([]byte{42}, maxPlainLength+1)
	if n, err := client.Write(payload); n != 0 || err != ErrWantWrite {
		t.Fatal(n, err)
	}
	if err := peer.addKeyUpdate(keyUpdateRequested); err != nil {
		t.Fatal(err)
	}
	if err := peer.flush(); err != nil {
		t.Fatal(err)
	}
	bio.input, bio.readErr = peerWire.Next(peerWire.Len()), os.ErrDeadlineExceeded
	var reply [1]byte
	if _, err := client.Read(reply[:]); !errors.Is(err, os.ErrDeadlineExceeded) || !client.keyUpdatePending {
		t.Fatal("read interrupted before KeyUpdate", err)
	}
	if _, err := peer.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	bio.input, bio.readErr = peerWire.Bytes(), nil
	if _, err := io.ReadFull(client, reply[:]); err != nil || reply[0] != 'x' {
		t.Fatalf("read retry %x: %v", reply, err)
	}

	// The peer must receive the rest of the old record, then the response
	// to KeyUpdate, then exactly one application record under the new key.
	out.credit = 2 * maxPlainLength
	if n, err := client.Write(payload); n != len(payload) || err != nil || client.keyUpdatePending {
		t.Fatal(n, err)
	}
	peer.transport = &clientWire
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(got, payload) || peer.readSequence != 1 {
		t.Fatalf("peer read after KeyUpdate: sequence %d, %v", peer.readSequence, err)
	}
}

func TestPeekReadAndFullDuplex(t *testing.T) {
	for _, id := range []uint16{0x1301, 0x1302, 0x1303, 0xc02f, 0xc030, 0xc013, 0xc014} {
		c, peer := recordConn(t, id), recordConn(t, id)
		var a, b bytes.Buffer
		x, y := bytes.Repeat([]byte("send"), maxPlainLength), bytes.Repeat([]byte("recv"), maxPlainLength+35)
		send := func(sender *Conn, out *bytes.Buffer, data []byte) *fragmentedBIO {
			bio := &fragmentedBIO{Conn: &boundedBIO{out: out, credit: 2 * len(data)}}
			sender.transport = bio
			if _, err := sender.Peek(make([]byte, 1)); err != ErrWantRead {
				t.Fatal(err)
			}
			if n, err := sender.Write(data); n != len(data) || err != nil {
				t.Fatal(n, err)
			}
			if err := sender.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			return bio
		}
		left, right := send(c, &a, x), send(peer, &b, y)
		left.input, right.input = b.Bytes(), a.Bytes()
		read := func(receiver *Conn, want []byte) {
			if _, err := receiver.Peek(make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			if got, err := io.ReadAll(receiver); err != nil || !bytes.Equal(got, want) {
				t.Fatalf("cipher %04x: received %d bytes, expected %d, error %v", id, len(got), len(want), err)
			}
		}
		read(c, y)
		read(peer, x)
	}
}

func TestCancelBlockedFatalAlert(t *testing.T) {
	a, b := observedPipe(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := testClientHandshake(ctx, a, &testOptions{}); done <- err }()
	awaitIO(t, a.writing)
	if _, err := b.Read(make([]byte, maxEncryptedLength+recordHeaderLength)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte{recordApplicationData, 3, 3, 0, 0}); err != nil {
		t.Fatal(err)
	}
	awaitIO(t, a.writing)
	cancel()
	if err := awaitIO(t, done); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

type delayedDeadlineConn struct {
	net.Conn
	setter, interrupted chan struct{}
	wroteAlert          chan struct{}
}

func (d *delayedDeadlineConn) SetWriteDeadline(at time.Time) error {
	close(d.setter)
	<-d.interrupted
	return d.Conn.SetWriteDeadline(at)
}

func (d *delayedDeadlineConn) SetDeadline(at time.Time) error {
	err := d.Conn.SetDeadline(at)
	close(d.interrupted)
	return err
}

func (d *delayedDeadlineConn) Write(p []byte) (int, error) {
	if len(p) != 0 && p[0] == recordAlert {
		close(d.wroteAlert)
		return 0, os.ErrDeadlineExceeded
	}
	return d.Conn.Write(p)
}

func TestCancelWhileSettingFatalDeadline(t *testing.T) {
	a, b := observedPipe(t)
	transport := &delayedDeadlineConn{a, make(chan struct{}), make(chan struct{}), make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := testClientHandshake(ctx, transport, &testOptions{}); done <- err }()
	awaitIO(t, a.writing)
	if _, err := b.Read(make([]byte, maxEncryptedLength+recordHeaderLength)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte{recordApplicationData, 3, 3, 0, 0}); err != nil {
		t.Fatal(err)
	}
	awaitIO(t, transport.setter)
	cancel()
	if err := awaitIO(t, done); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	select {
	case <-transport.wroteAlert:
		t.Fatal("attempted a blocking alert write after cancellation")
	default:
	}
}

func TestFlushPreservesRecordAndFlightOrder(t *testing.T) {
	for _, stop := range []int{0, 1, 2, 4, 5, 7} {
		transport := &timeoutConn{stop: stop}
		c := &Conn{transport: transport}
		if err := c.writeBuffer.ensureCap(2); err != nil {
			t.Fatal(err)
		}
		if cap(c.writeBuffer.data) != 2 {
			t.Fatal("inline write capacity")
		}
		copy(c.writeBuffer.remaining(), []byte("ab"))
		c.writeBuffer.didWrite(2)
		c.pendingFlight = []byte("cdefg")
		err := c.flush()
		if stop < 7 {
			if !errors.Is(err, os.ErrDeadlineExceeded) || transport.buf.Len() != stop {
				t.Fatalf("stop=%d output=%q err=%v", stop, transport.buf.String(), err)
			}
			if string(c.pendingFlight) != "cdefg" || int(c.pendingFlightOffset)+2 != stop+len(c.writeBuffer.data) {
				t.Fatalf("stop=%d changed flight=%q offset=%d", stop, c.pendingFlight, c.pendingFlightOffset)
			}
			err = c.flush()
		}
		if err != nil || c.pendingFlightOffset != 0 || transport.buf.String() != "abcdefg" || c.writeBuffer.data != nil || c.pendingFlight != nil {
			t.Fatalf("stop=%d output=%q err=%v", stop, transport.buf.String(), err)
		}
	}
}

func TestTLSWriteWithPartialFlight(t *testing.T) {
	for _, failSeal := range []bool{false, true} {
		transport := &timeoutConn{stop: 2}
		c := &Conn{transport: transport}
		c.pendingFlight = []byte("abcde")
		if err := c.flush(); !errors.Is(err, os.ErrDeadlineExceeded) || c.pendingFlightOffset != 2 {
			t.Fatal("partial flight", err)
		}
		if failSeal {
			c.writeSequence = ^uint64(0)
		}
		_, err := c.doTLSWrite(recordApplicationData, []byte("x"))
		if (err != nil) != failSeal || c.pendingFlight != nil || c.pendingFlightOffset != 0 {
			t.Fatalf("err=%v flight=%q offset=%d", err, c.pendingFlight, c.pendingFlightOffset)
		}
		want := "abcde"
		if !failSeal {
			want += string([]byte{recordApplicationData, 3, 1, 0, 1, 'x'})
		}
		if err := c.writeBufferFlush(); err != nil || transport.buf.String() != want {
			t.Fatalf("output=%q want %q err=%v", transport.buf.String(), want, err)
		}
	}
}

func TestFailedSealRetainsEarlierFlight(t *testing.T) {
	c := &Conn{ssl3State: ssl3State{pendingFlight: []byte("earlier"), writeSequence: ^uint64(0)}}
	if err := c.addRecordToFlight(recordHandshake, []byte("next")); err == nil || string(c.pendingFlight) != "earlier" {
		t.Fatalf("pending=%q err=%v", c.pendingFlight, err)
	}
}

func TestMissingTLSBIO(t *testing.T) {
	c := new(Conn)
	if err := c.readBufferExtendTo(recordHeaderLength); err != SSL_R_BIO_NOT_SET {
		t.Fatal("missing read BIO", err)
	}
	c.pendingFlight = []byte("flight")
	if err := c.flush(); err != SSL_R_BIO_NOT_SET {
		t.Fatal("missing write BIO", err)
	}
	c.pendingFlight = nil
	c.writeShutdown = shutdownCloseNotify
	if err := c.flush(); err != nil {
		t.Fatal("empty stream flight", err)
	}
}

func TestTLSWriteBeforeBIO(t *testing.T) {
	c := new(Conn)
	c.pendingFlight = []byte("abc")
	c.pendingFlightOffset = 1
	c.keyUpdatePending = true
	for _, in := range [][]byte{nil, []byte("x")} {
		n, err := c.doTLSWrite(recordApplicationData, in)
		if n != 0 || err != SSL_R_BIO_NOT_SET || c.writeSequence != 0 || c.writeBuffer.data != nil ||
			string(c.pendingFlight) != "abc" || c.pendingFlightOffset != 1 || !c.keyUpdatePending {
			t.Fatalf("write %q: n=%d, err=%v, seq=%d, flight=%q at %d", in, n, err, c.writeSequence, c.pendingFlight, c.pendingFlightOffset)
		}
	}
	c.writeBuffer.data = []byte("record")
	if err := c.flush(); err != SSL_R_BIO_NOT_SET || string(c.writeBuffer.data) != "record" {
		t.Fatalf("flush: err=%v, buffer=%q", err, c.writeBuffer.data)
	}
	c.pendingWrite = []byte("xy")
	c.pendingWriteType = recordApplicationData
	if _, err := c.doTLSWrite(recordApplicationData, []byte("x")); err != SSL_R_BAD_WRITE_RETRY {
		t.Fatal("wrong retry length", err)
	}
	if _, err := c.doTLSWrite(recordAlert, c.pendingWrite); err != SSL_R_BAD_WRITE_RETRY {
		t.Fatal("wrong retry type", err)
	}
	moved := bytes.Clone(c.pendingWrite)
	if _, err := c.doTLSWrite(recordApplicationData, moved); err != SSL_R_BAD_WRITE_RETRY {
		t.Fatal("accepted a moved buffer by default", err)
	}
	if _, err := c.doTLSWrite(recordApplicationData, c.pendingWrite); err != SSL_R_BIO_NOT_SET {
		t.Fatal("valid retry without BIO", err)
	}
	bio := &timeoutConn{stop: -1}
	c.transport = bio
	c.SetMode(SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER)
	if n, err := c.doTLSWrite(recordApplicationData, moved); n != 2 || err != nil || bio.buf.String() != "record" {
		t.Fatalf("retry after attaching BIO: %d, %v, %q", n, err, bio.buf.String())
	}
	if n, err := c.doTLSWrite(recordApplicationData, nil); n != 0 || err != nil || bio.buf.String() != "recordbc" || c.keyUpdatePending {
		t.Fatalf("flush remaining flight: %d, %v, %q", n, err, bio.buf.String())
	}
}

func TestSSLSetConnectState(t *testing.T) {
	ctx, err := NewContext(false)
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := NewSSL(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h := c.hs
	if err := c.Handshake(); err != SSL_R_CONNECTION_TYPE_NOT_SET {
		t.Fatal("handshake", err)
	}
	if _, err := c.Peek(make([]byte, 1)); err != SSL_R_UNINITIALIZED {
		t.Fatal("peek", err)
	}
	var b [1]byte
	if n, err := c.Read(b[:]); n != 0 || err != SSL_R_UNINITIALIZED {
		t.Fatal("read", n, err)
	}
	if n, err := c.Write(b[:]); n != 0 || err != SSL_R_UNINITIALIZED {
		t.Fatal("write", n, err)
	}
	if err := c.CloseWrite(); err != SSL_R_UNINITIALIZED {
		t.Fatal("shutdown", err)
	}
	if c.hs != h || c.pendingFlight != nil || c.readShutdown != shutdownNone ||
		c.writeShutdown != shutdownNone || c.readError != nil {
		t.Fatal("uninitialized operations changed the SSL state")
	}
	c.SetConnectState()
	if err := c.Handshake(); err != SSL_R_BIO_NOT_SET || len(c.pendingFlight) == 0 {
		t.Fatal("retry", err)
	}
	flight := bytes.Clone(c.pendingFlight)
	c.SetConnectState()
	if err := c.Handshake(); err != SSL_R_BIO_NOT_SET || c.hs != h || !bytes.Equal(c.pendingFlight, flight) {
		t.Fatal("repeated SSL_set_connect_state changed the first flight", err)
	}
}

func TestQUICSetConnectState(t *testing.T) {
	ctx, err := NewContext(false)
	if err != nil {
		t.Fatal(err)
	}
	if err := ctx.SetMinProtoVersion(TLS13); err != nil {
		t.Fatal(err)
	}
	rec := new(quicTestCallbacks)
	ctx.SetQUICMethod(rec)
	q, config, err := NewSSL(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Abort()
	if !config.SetQUICTransportParams([]byte{1}) || config.SetALPNProtos([]byte{2, 'h', '3'}) != nil {
		t.Fatal("QUIC options")
	}
	if err := q.InitQUIC(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := q.Handshake(); err != SSL_R_CONNECTION_TYPE_NOT_SET || q.readError != nil || len(rec.flight) != 0 {
		t.Fatalf("handshake before SSL_set_connect_state: %v", err)
	}
	q.SetConnectState()
	if err := q.Handshake(); err != ErrWantRead || len(rec.flight) == 0 {
		t.Fatalf("handshake after SSL_set_connect_state: %v", err)
	}
}

func TestAttachBIOAfterHandshakeRetry(t *testing.T) {
	ctx, err := NewContext(false)
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := NewSSL(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c.SetConnectState()
	if err := c.Handshake(); err != SSL_R_BIO_NOT_SET || c.hs.wait != hsFlush || len(c.pendingFlight) == 0 {
		t.Fatal("initial handshake", err)
	}
	flight := bytes.Clone(c.pendingFlight)
	if _, err := c.Peek(make([]byte, 1)); err != SSL_R_BIO_NOT_SET || c.readShutdown != shutdownNone {
		t.Fatal("peek", err)
	}
	if _, err := c.Write([]byte("x")); err != SSL_R_BIO_NOT_SET || c.writeShutdown != shutdownNone {
		t.Fatal("write", err)
	}
	var out bytes.Buffer
	c.SetBIO(context.Background(), &fragmentedBIO{Conn: &boundedBIO{out: &out, credit: len(flight)}})
	if err := c.Handshake(); err != ErrWantRead || !bytes.Equal(out.Bytes(), flight) || c.pendingFlight != nil {
		t.Fatalf("retry wrote %d/%d: %v", out.Len(), len(flight), err)
	}
}

func TestHandshakeRecordErrorRestored(t *testing.T) {
	bio := &fragmentedBIO{
		Conn:  &boundedBIO{out: io.Discard, credit: 65536},
		input: []byte{recordAlert, 3, 3, 0, 2, alertFatal, SSL_AD_HANDSHAKE_FAILURE},
	}
	c, err := newTestClient(context.Background(), bio, &testOptions{ServerName: "proxy.test"})
	if err != nil {
		t.Fatal(err)
	}
	err = c.Handshake()
	if !errors.Is(err, SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO) || c.readShutdown != shutdownError ||
		!bytes.Equal(appendSSLReasons(nil, err), []byte{4, 16, 0, 154}) {
		t.Fatalf("missing handshake failure: %v", err)
	}
	bio.input = []byte{recordHandshake}
	// ssl_open_handshake saves the raw alert. ssl_run_handshake adds a
	// second reason on each call, while SSL_peek replays just the first.
	if !errors.Is(c.Handshake(), SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO) {
		t.Fatal("handshake retry lost the ClientHello diagnostic")
	}
	_, err = c.Peek(make([]byte, 1))
	alert, ok := err.(*AlertError)
	if !ok || !alert.Remote || alert.Alert != SSL_AD_HANDSHAKE_FAILURE || !errors.Is(alert, Reason(SSL_AD_REASON_OFFSET+int(SSL_AD_HANDSHAKE_FAILURE))) {
		t.Fatalf("peek did not restore the original alert: %v", alert)
	}
	if !errors.Is(c.Handshake(), SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO) || len(bio.input) != 1 {
		t.Fatal("retry after peek consumed input or lost the handshake error")
	}
}

func TestRecordAlertRestoresReadError(t *testing.T) {
	for _, credit := range []int{0, 7, 14} {
		var out bytes.Buffer
		bio := parseTransport{Conn: &boundedBIO{out: &out, credit: credit, err: io.ErrClosedPipe}, data: bytes.NewReader([]byte{recordApplicationData, 3, 3, 0, 0, 0xff})}
		c := testClientConnection(&testOptions{}, bio, nil)
		c.hs.wait = hsReadServerHello
		err := c.doHandshake()
		if !errors.Is(err, SSL_R_UNEXPECTED_RECORD) || c.readError != err || c.writeShutdown != shutdownError || c.alertDispatch != (credit == 0) {
			t.Fatalf("credit=%d err=%v read=%v shutdown=%d pending=%t", credit, err, c.readError, c.writeShutdown, c.alertDispatch)
		}
		if c.doHandshake() != err || c.readImpl() != err || bio.data.Len() != 1 {
			t.Fatal("retry lost read error or consumed more input")
		}
		var want []byte
		if credit != 0 {
			want = []byte{recordAlert, 3, 1, 0, 2, alertFatal, SSL_AD_UNEXPECTED_MESSAGE}
		}
		if !bytes.Equal(out.Bytes(), want) {
			t.Fatalf("credit=%d alert=%x", credit, out.Bytes())
		}
	}
}

func TestReadErrorBeforeRecordDispatch(t *testing.T) {
	c := new(Conn)
	saved := decodeError("earlier record")
	c.setReadError(saved)
	in := []byte{recordAlert, 3, 3, 0, 2, alertWarning, SSL_AD_CLOSE_NOTIFY}
	for _, open := range []func(*byte, []byte) (int, openRecordResult, error){c.sslOpenHandshake, c.sslOpenChangeCipherSpec} {
		alert := SSL_AD_DECODE_ERROR
		if n, ret, err := open(&alert, in); n != 0 || ret != openRecordError || alert != 0 || err != saved {
			t.Fatalf("read after failure: %d, %v, %v", n, ret, err)
		}
	}
	alert := SSL_AD_DECODE_ERROR
	if body, n, ret, err := c.sslOpenAppData(&alert, in); body != nil || n != 0 || ret != openRecordError || alert != 0 || err != saved {
		t.Fatalf("read after failure: %x, %d, %v, %v", body, n, ret, err)
	}
}

func TestQUICPostHandshakeChecksStateBeforeSavedReadError(t *testing.T) {
	q := newTestQUICClient(&testOptions{}, nil, &quicTestCallbacks{})
	defer q.Abort()
	saved := decodeError("earlier record")
	q.setReadError(saved)
	if err := q.ProcessQUICPostHandshake(); err != ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED {
		t.Fatalf("post-handshake during handshake returned %v", err)
	}
	q.hs.handshakeFinalized = true
	if q.ProcessQUICPostHandshake() != saved {
		t.Fatal("lost earlier read error")
	}
}

type observeQUICAlert struct {
	quicTestCallbacks
	readShutdown shutdownState
}

func (cb *observeQUICAlert) SendAlert(conn *Conn, level EncryptionLevel, code byte) bool {
	cb.readShutdown = conn.readShutdown
	return cb.quicTestCallbacks.SendAlert(conn, level, code)
}

func TestQUICPostHandshakeReadErrorRestored(t *testing.T) {
	callbacks := &observeQUICAlert{}
	q := newTestQUICClient(&testOptions{}, nil, callbacks)
	if err := q.InitQUIC(context.Background()); err != nil {
		t.Fatal(err)
	}
	q.version, q.hs = TLS13, nil
	q.quicReadLevel, q.quicWriteLevel = EncryptionApplication, EncryptionApplication
	if err := q.ProvideQUICData(EncryptionApplication, handshakeMessage(mtFinished, nil)); err != nil {
		t.Fatal(err)
	}
	err := q.ProcessQUICPostHandshake()
	expectAlert(t, err, SSL_AD_UNEXPECTED_MESSAGE)
	if callbacks.readShutdown != shutdownNone {
		t.Fatal("saved read error before sending the alert")
	}
	if q.ProcessQUICPostHandshake() != err || q.readShutdown != shutdownError || !bytes.Equal(callbacks.alerts, []byte{SSL_AD_UNEXPECTED_MESSAGE}) {
		t.Fatal("post-handshake retry lost the error or sent a second alert")
	}
}

// As in check_config_shedding in testdata/parse.cc, enter the last state
// directly so the test can observe the configuration on both sides of
// SSL_do_handshake and of the socket's subsequent ALPN policy decision.
func TestFalseStart(t *testing.T) {
	for _, tc := range []struct {
		enable, alpn bool
		suite        uint16
		expect       bool
	}{
		{true, true, 0xc02f, true},
		{true, true, 0xc030, true},
		{false, true, 0xc02f, false},
		{true, false, 0xc02f, false},
		{true, true, 0xc013, false},
		{true, true, 0x009c, false},
	} {
		name := fmt.Sprintf("%04x/enable=%t/alpn=%t", tc.suite, tc.enable, tc.alpn)
		t.Run(name, func(t *testing.T) {
			bio := &fragmentedBIO{Conn: &boundedBIO{out: io.Discard, credit: 65536}}
			c := testClientConnection(&testOptions{EnableFalseStart: tc.enable}, bio, nil)
			c.SetRenegotiateMode(RenegotiateExplicit)
			c.SetShedHandshakeConfig(true)
			h := c.hs
			c.version = TLS12
			h.getNewSession()
			h.newCipher = GetCipherByValue(tc.suite)
			h.newSession.cipher = h.newCipher
			h.transcript.initHash(h.newCipher)
			if tc.alpn {
				c.alpnSelected = "h2"
			}
			if !h.transcript.update([]byte{mtFinished, 0, 0, 12, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}) {
				t.Fatal("transcript update")
			}
			expected := h.transcript.getHash()
			h.state = stateFinishFlight
			if !c.InInit() || c.InFalseStart() || len(h.newSession.originalHandshakeHash) != 0 {
				t.Fatal("unexpected initial state")
			}
			err := c.Handshake()
			if (tc.expect && err != nil) || (!tc.expect && err != ErrWantRead) ||
				c.InFalseStart() != tc.expect || c.canWrite() != tc.expect || !c.InInit() {
				t.Fatal("unexpected finish flight", err)
			}
			if !bytes.Equal(h.newSession.originalHandshakeHash, expected) {
				t.Fatalf("handshake hash %x, want %x", h.newSession.originalHandshakeHash, expected)
			}
			c.SetRenegotiateMode(RenegotiateNever)
			if c.hs != h || c.config == nil {
				t.Fatal("lost unfinished handshake")
			}
			bio.input = []byte{recordAlert, 3, 3, 0, 2, alertWarning, SSL_AD_CLOSE_NOTIFY}
			handshake := func() {
				t.Helper()
				alert, ok := c.Handshake().(*AlertError)
				if !ok || !alert.Remote || alert.Alert != SSL_AD_CLOSE_NOTIFY ||
					alert.Err != io.ErrUnexpectedEOF || len(appendSSLReasons(nil, alert)) != 0 {
					t.Fatal("expected SSL_ERROR_ZERO_RETURN", alert)
				}
			}
			payload := func(n int, err error) {
				t.Helper()
				if n != 0 || err != SSL_R_SSL_HANDSHAKE_FAILURE {
					t.Fatal("expected SSL_R_SSL_HANDSHAKE_FAILURE", n, err)
				}
			}
			handshake()
			payload(c.Peek(make([]byte, 1)))
			payload(c.Read(make([]byte, 1)))
			if !tc.expect {
				payload(c.Write([]byte{0}))
			}
			handshake()
			if c.InFalseStart() != tc.expect || !c.InInit() || c.readShutdown != shutdownCloseNotify {
				t.Fatal("lost handshake state after close_notify")
			}
		})
	}
}

func TestHandshakePayloadCloseNotify(t *testing.T) {
	// A fatal alert with the same description and a raw transport EOF both
	// take different paths from the peer's warning-level close_notify.
	for _, tc := range []struct {
		wire []byte
		want error
	}{
		{[]byte{recordAlert, 3, 3, 0, 2, alertWarning, SSL_AD_CLOSE_NOTIFY}, SSL_R_SSL_HANDSHAKE_FAILURE},
		{[]byte{recordAlert, 3, 3, 0, 2, alertFatal, SSL_AD_CLOSE_NOTIFY}, Reason(SSL_AD_REASON_OFFSET + int(SSL_AD_CLOSE_NOTIFY))},
		{nil, io.ErrUnexpectedEOF},
	} {
		for _, write := range []bool{false, true} {
			bio := parseTransport{Conn: &boundedBIO{out: io.Discard, credit: 65536}, data: bytes.NewReader(tc.wire)}
			c := testClientConnection(&testOptions{ServerName: "proxy.test"}, bio, nil)
			var err error
			if write {
				_, err = c.Write([]byte{'q'})
			} else {
				_, err = c.Read(make([]byte, 1))
			}
			if !errors.Is(err, tc.want) || (tc.want != SSL_R_SSL_HANDSHAKE_FAILURE && errors.Is(err, SSL_R_SSL_HANDSHAKE_FAILURE)) {
				t.Fatalf("wire %x, write=%t: %v, want %v", tc.wire, write, err, tc.want)
			}
		}
	}
}

func TestHandshakeConfigShedding(t *testing.T) {
	ctx, err := NewContext(false)
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []uint16{TLS12, TLS13} {
		for _, mode := range []RenegotiateMode{RenegotiateNever, RenegotiateExplicit} {
			for _, enable := range []bool{false, true} {
				c, cfg, err := NewSSL(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if cfg.shedHandshakeConfig || !cfg.UseNewALPSCodepoint || c.renegotiateMode != RenegotiateNever {
					t.Fatal("SSL_new did not use the SSL_CONFIG defaults")
				}
				c.SetConnectState()
				c.SetRenegotiateMode(mode)
				c.SetShedHandshakeConfig(!enable)
				c.SetShedHandshakeConfig(enable)
				c.version = version
				c.hs.state = stateDone
				if c.config != cfg || cfg.shedHandshakeConfig != enable {
					t.Fatal("configuration released during handshake")
				}
				if err := c.doHandshake(); err != nil || c.hs != nil {
					t.Fatalf("completing handshake: %v", err)
				}
				wantConfig := !enable || version == TLS12 && mode == RenegotiateExplicit
				if (c.config != nil) != wantConfig {
					t.Fatalf("version %#x mode %d shedding %v, want config %v", version, mode, enable, wantConfig)
				}
				c.SetRenegotiateMode(RenegotiateNever)
				if (c.config != nil) == enable {
					t.Fatal("wrong lifetime after disabling renegotiation")
				}
				c.SetShedHandshakeConfig(true)
				if (c.config != nil) == enable {
					t.Fatal("the shedding setter released or recreated the configuration")
				}
				c.SetRenegotiateMode(RenegotiateNever)
				if c.config != nil {
					t.Fatal("configuration retained after policy reevaluation")
				}
			}
		}
	}

	c, cfg, err := NewSSL(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c.SetConnectState()
	c.SetRenegotiateMode(RenegotiateExplicit)
	c.SetShedHandshakeConfig(true)
	c.version = TLS12
	c.hs.wait, c.hs.state = hsEarlyReturn, stateDone
	if err := c.doHandshake(); err != nil {
		t.Fatal(err)
	}
	c.SetRenegotiateMode(RenegotiateNever)
	if c.hs == nil || c.config != cfg || c.hs.config != cfg {
		t.Fatal("False Start released configuration before the server Finished")
	}
	if err := c.doHandshake(); err != nil || c.hs != nil || c.config != nil {
		t.Fatalf("finishing after False Start: %v", err)
	}
}

func TestContextDefaultsAndNewConnection(t *testing.T) {
	if c, cfg, err := NewSSL(nil); c != nil || cfg != nil || err != SSL_R_NULL_SSL_CTX {
		t.Fatal(c, err)
	}
	for _, software := range []bool{false, true} {
		ctx, err := NewContext(software)
		if err != nil {
			t.Fatal(err)
		}
		if ctx.MinVersion != TLS12 || ctx.MaxVersion != TLS13 || len(ctx.Groups) == 0 ||
			ctx.SessionTimeout != defaultSessionTimeout || len(ctx.cipherList.ciphers) == 0 ||
			len(ctx.tls13CipherList.ciphers) != 3 {
			t.Fatal("wrong SSL_CTX defaults")
		}
		if ctx.SetTimeout(42) != defaultSessionTimeout || ctx.SetTimeout(0) != 42 ||
			ctx.SessionTimeout != defaultSessionTimeout {
			t.Fatal("SSL_CTX_set_timeout did not exchange the previous value")
		}
		if err := ctx.SetMinProtoVersion(0xffff); err != SSL_R_UNKNOWN_SSL_VERSION || ctx.MinVersion != TLS12 {
			t.Fatalf("invalid min version: %v", err)
		}
		if err := ctx.SetMaxProtoVersion(0xffff); err != SSL_R_UNKNOWN_SSL_VERSION || ctx.MaxVersion != TLS13 {
			t.Fatalf("invalid max version: %v", err)
		}
		if ctx.SetALPNProtos([]byte{2, 'h', '2'}) != nil || ctx.SetRequestedTrustAnchors([]byte{1, 9}) != nil ||
			ctx.SetVerifyAlgorithmPrefs([]uint16{SignMLDSA44}) != nil {
			t.Fatal("configuring context")
		}
		callbacks := &quicTestCallbacks{}
		if !ctx.AddCertCompressionAlg(CertCompression{ID: 2}) {
			t.Fatal("compression")
		}
		ctx.SetQUICMethod(callbacks)
		c, cfg, err := NewSSL(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if c.hs == nil || c.hs.config != cfg || c.config != cfg || c.hs.ssl != c || !c.aeadReadCtx.isNull() || !c.aeadWriteCtx.isNull() {
			t.Fatal("incomplete TLS state")
		}
		if c.quicMethod != callbacks || c.ctx != ctx {
			t.Fatal("SSL_new did not bind the context QUIC method to SSL")
		}
		firstGroup := ctx.Groups[0]
		ctx.Groups[0] = 0
		ctx.alpnClientProtoList[1] = 'x'
		ctx.RequestedTrustAnchors[1] = 0
		ctx.VerifySigAlgs[0] = 0
		ctx.tls13CipherList.ciphers[0] = nil
		ctx.tls13CipherList.inGroupFlags[0] = software
		if c.ctx.CertCompression[0].ID != 2 || cfg.Groups[0] != firstGroup || cfg.alpnClientProtoList[1] != 'h' ||
			cfg.RequestedTrustAnchors[1] != 9 || cfg.VerifySigAlgs[0] != SignMLDSA44 ||
			cfg.tls13CipherList.ciphers[0] == nil || cfg.tls13CipherList.inGroupFlags[0] == software {
			t.Fatal("SSL_new retained mutable SSL_CTX lists")
		}
	}
}

func TestSetVerifyAlgorithmPrefs(t *testing.T) {
	var cfg Config
	prefs := []uint16{SignMLDSA65, signRSAPKCS1MD5SHA1, SignECDSAP256SHA256}
	if err := cfg.SetVerifyAlgorithmPrefs(prefs); err != nil {
		t.Fatal(err)
	}
	prefs[0] = 0
	for _, tc := range []struct {
		prefs []uint16
		want  Reason
	}{
		{[]uint16{signRSAPKCS1MD5SHA1}, SSL_R_INVALID_SIGNATURE_ALGORITHM},
		{[]uint16{0x1234}, SSL_R_INVALID_SIGNATURE_ALGORITHM},
		{[]uint16{0x1234, 0x1234}, SSL_R_DUPLICATE_SIGNATURE_ALGORITHM},
		{[]uint16{SignMLDSA65, SignECDSAP256SHA256, SignMLDSA65}, SSL_R_DUPLICATE_SIGNATURE_ALGORITHM},
	} {
		if err := cfg.SetVerifyAlgorithmPrefs(tc.prefs); err != tc.want {
			t.Fatalf("%x: got %v want %v", tc.prefs, err, tc.want)
		}
		if len(cfg.VerifySigAlgs) != 2 || cfg.VerifySigAlgs[0] != SignMLDSA65 || cfg.VerifySigAlgs[1] != SignECDSAP256SHA256 {
			t.Fatalf("overwrote accepted preferences: %x", cfg.VerifySigAlgs)
		}
	}
	if err := cfg.SetVerifyAlgorithmPrefs(nil); err != nil || len(cfg.VerifySigAlgs) > 0 {
		t.Fatal("empty list should restore defaults")
	}
}

// Low-level tests can seed arbitrary context and connection options,
// including invalid input. The socket and QUIC tests use their real SSL.
func newTestClientWithOptions(options *testOptions, quic QUICMethod) (*Conn, error) {
	ctx, err := NewContext(options.NoAESHardware)
	if err != nil {
		return nil, err
	}
	if err := ctx.SetMinProtoVersion(options.MinVersion); err != nil {
		return nil, err
	}
	if err := ctx.SetMaxProtoVersion(options.MaxVersion); err != nil {
		return nil, err
	}
	ctx.CustomVerifyCallback = options.CustomVerifyCallback
	ctx.Now = options.Now
	ctx.NewSessionCallback = options.NewSessionCallback
	ctx.CertCallback = options.CertCallback
	ctx.GreaseEnabled = options.GreaseEnabled
	ctx.GreaseSigAlgs = options.GreaseSigAlgs
	ctx.ReverifyOnResume = options.ReverifyOnResume
	ctx.EnableEarlyData = options.EnableEarlyData
	if options.SessionTimeout != 0 {
		ctx.SetTimeout(options.SessionTimeout)
	}
	for _, alg := range options.CertCompression {
		if !ctx.AddCertCompressionAlg(alg) {
			return nil, errors.New("TLS: duplicate certificate compression algorithm")
		}
	}
	ctx.SetQUICMethod(quic)
	c, _, err := NewSSL(ctx)
	if err != nil {
		return nil, err
	}
	if err := c.applyTestOptions(options); err != nil {
		return nil, err
	}
	return c, nil
}

// Reapply setters for options which may have been populated directly on
// the Go struct. Each mutable input is owned by the new SSL_CONFIG.
func (c *Conn) applyTestOptions(options *testOptions) error {
	cfg := c.config
	if options.ServerName != "" {
		if err := c.SetTLSExtHostName(options.ServerName); err != nil {
			return err
		}
	}
	if len(options.Groups) > 0 {
		if err := cfg.setGroupIDsAndFlags(options.Groups); err != nil {
			return err
		}
	}
	if options.KeyShares != nil {
		if err := cfg.SetClientKeyShares(options.KeyShares); err != nil {
			return err
		}
	}
	if !options.LegacyServerConnect {
		c.ClearOptions(SSL_OP_LEGACY_SERVER_CONNECT)
	}
	if options.EnableFalseStart {
		c.SetMode(SSL_MODE_ENABLE_FALSE_START)
	}
	if options.VerifySigAlgs != nil {
		if err := cfg.SetVerifyAlgorithmPrefs(options.VerifySigAlgs); err != nil {
			return err
		}
	}
	cfg.UseNewALPSCodepoint = options.UseNewALPSCodepoint
	if err := cfg.SetALPNProtos(options.alpnClientProtoList); err != nil {
		return err
	}
	for _, alps := range options.alpsConfigs {
		if !cfg.AddApplicationSettings(alps.protocol, alps.settings) {
			return ERR_R_INTERNAL_ERROR
		}
	}
	cfg.EnableSCT = options.EnableSCT
	cfg.EnableOCSP = options.EnableOCSP
	cfg.EnableECHGrease = options.EnableECHGrease
	cfg.PermuteExtensions = options.PermuteExtensions
	if options.RequestedTrustAnchors != nil {
		if err := cfg.SetRequestedTrustAnchors(options.RequestedTrustAnchors); err != nil {
			return err
		}
	}
	if options.serverPaddingRequest != nil {
		padding := *options.serverPaddingRequest
		cfg.serverPaddingRequest = &padding
	}
	return nil
}

// newTestClient sets the connect state without doing I/O. A non-blocking BIO
// drives Handshake, Peek, Read and Write from its readiness callbacks.
func newTestClient(ctx context.Context, transport net.Conn, config *testOptions) (*Conn, error) {
	if transport == nil || config == nil {
		return nil, errors.New("TLS: missing transport or config")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c, err := newTestClientWithOptions(config, nil)
	if err != nil {
		return nil, err
	}
	// The HTTPS proxy's SSLConfig never enables early data. Only QUIC has a
	// replay path for rejected 0-RTT in this client.
	c.EnableEarlyData = false
	c.SetBIO(ctx, transport)
	c.SetConnectState()
	return c, nil
}

// testClientHandshake drives a blocking transport and takes no ownership on
// failure. A successful TLS 1.2 False Start defers the server's Finished.
func testClientHandshake(ctx context.Context, transport net.Conn, config *testOptions) (*Conn, error) {
	c, err := newTestClient(ctx, transport, config)
	if err != nil {
		return nil, err
	}
	c.transport = &blockingHandshakeBIO{Conn: transport, ctx: ctx, c: c}
	var cancel, done chan struct{}
	if ctx.Done() != nil {
		cancel, done = make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			select {
			case <-ctx.Done():
				if err := transport.SetDeadline(time.Now()); err != nil {
					_ = transport.Close()
				}
			case <-cancel:
			}
		}()
	}
	err = c.Handshake()
	if cancel != nil {
		close(cancel)
		<-done
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

// testClientHandshake uses net.Pipe directly without SocketBIOAdapter.
type blockingHandshakeBIO struct {
	net.Conn
	ctx context.Context
	c   *Conn
}

func (b *blockingHandshakeBIO) Write(p []byte) (int, error) {
	if b.c.writeShutdown == shutdownError {
		deadline := time.Now().Add(time.Second)
		if limit, ok := b.ctx.Deadline(); ok && limit.Before(deadline) {
			deadline = limit
		}
		if err := b.Conn.SetWriteDeadline(deadline); err != nil {
			return 0, err
		}
		if err := b.ctx.Err(); err != nil {
			return 0, err
		}
	}
	return b.Conn.Write(p)
}

func TestTLSNewRejectsMissingConfig(t *testing.T) {
	c := &Conn{}
	c.version = TLS13
	if err := tlsNew(c); err == nil || c.hs != nil || c.version != TLS13 {
		t.Fatal("tls_new published SSL3_STATE without a handshake config")
	}
}

func TestRecordStateQUICLevels(t *testing.T) {
	for _, method := range []QUICMethod{nil, new(quicTestCallbacks)} {
		c := testClientConnection(&testOptions{}, nil, method)
		ctx := aeadContext{cipher: GetCipherByValue(0x1301)}
		c.readSequence, c.writeSequence = 4, 7
		want := EncryptionInitial
		if method != nil {
			// Early data uses the transport's keys, never the TLS handshake level.
			if err := c.setWriteState(EncryptionEarlyData, ctx, nil); err != nil {
				t.Fatal(err)
			}
			if c.quicWriteLevel != EncryptionInitial || c.writeSequence != 7 || c.aeadWriteCtx.cipher != nil {
				t.Fatal("0-RTT changed the record state")
			}
			want = EncryptionHandshake
		}
		if err := c.setReadState(EncryptionHandshake, ctx, nil); err != nil {
			t.Fatal(err)
		}
		if err := c.setWriteState(EncryptionHandshake, ctx, nil); err != nil {
			t.Fatal(err)
		}
		if c.quicReadLevel != want || c.quicWriteLevel != want {
			t.Errorf("QUIC=%v, read/write levels %d/%d, want %d", method != nil, c.quicReadLevel, c.quicWriteLevel, want)
		}
		if c.readSequence != 0 || c.writeSequence != 0 || c.aeadReadCtx.cipher != ctx.cipher || c.aeadWriteCtx.cipher != ctx.cipher {
			t.Fatal("handshake keys did not replace the record state")
		}
	}
}

func TestSharedContextOptions(t *testing.T) {
	ctx, err := NewContext(false)
	if err != nil {
		t.Fatal(err)
	}
	ctx.NewSessionCallback = func(owner *Conn, ticket *Session) {
		*owner.GetExData().(**Session) = ticket
	}
	if ctx.options != SSL_OP_ALL || ctx.GetMode() != SSL_MODE_NO_AUTO_CHAIN || ctx.EnableEarlyData {
		t.Fatal("unexpected SSL_CTX default options")
	}
	ctx.mode |= SSL_MODE_ENABLE_FALSE_START
	ctx.EnableEarlyData = true
	ctx.Now = func() time.Time { return time.Unix(1010, 0) }
	ctx.AddCertCompressionAlg(CertCompression{ID: CertCompressionBrotli})
	c, cfg, err := NewSSL(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ctx.SetQUICMethod(new(quicTestCallbacks))
	q, qcfg, err := NewSSL(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if c.GetOptions() != SSL_OP_ALL || c.GetMode() != SSL_MODE_NO_AUTO_CHAIN|SSL_MODE_ENABLE_FALSE_START || !c.EnableEarlyData {
		t.Error("SSL_new did not inherit the context options and mode")
	}
	if c.ctx != ctx || q.ctx != ctx || cfg == qcfg || cfg == &ctx.Config {
		t.Fatal("expected two independent SSL_CONFIGs sharing one SSL_CTX")
	}
	c.EnableEarlyData = false
	q.ClearMode(SSL_MODE_ENABLE_FALSE_START)
	if !ctx.EnableEarlyData || !q.EnableEarlyData || ctx.GetMode()&SSL_MODE_ENABLE_FALSE_START == 0 || c.GetMode() != ctx.GetMode() || q.GetMode() != SSL_MODE_NO_AUTO_CHAIN {
		t.Fatal("connection option changed a context default")
	}
	if c.SetTLSExtHostName("first.example") != nil || q.SetTLSExtHostName("second.example") != nil {
		t.Fatal("failed to set SNI")
	}
	var tcpTicket, quicTicket *Session
	c.SetExData(&tcpTicket)
	q.SetExData(&quicTicket)
	for _, s := range []*Conn{c, q} {
		s.establishedSession = testPSK()
		s.establishedSession.isQUIC = s.isQUIC()
		s.SetShedHandshakeConfig(true)
		s.SetConnectState()
		s.version = TLS13
		s.hs.state = stateDone
		if err := s.doHandshake(); err != nil || s.hs != nil || s.config != nil {
			t.Fatalf("completing handshake: %v", err)
		}
		if s.ctx != ctx || &s.ctx.CertCompression[0] != &ctx.CertCompression[0] {
			t.Fatal("SSL_new copied or dropped the shared certificate compression list")
		}
	}
	if c.ServerName() != "first.example" || q.ServerName() != "second.example" {
		t.Fatal("releasing SSL_CONFIG discarded the connection's SNI")
	}
	if c.SetTLSExtHostName("third.example") != nil || q.ServerName() != "second.example" {
		t.Fatal("SNI setter after releasing SSL_CONFIG affected another SSL")
	}
	ticket := messageForTest(mtNewSessionTicket, ticketForTest(90, []byte{12, 34, 56})...)
	if err := c.processNewSessionTicket(ticket); err != nil || tcpTicket == nil || tcpTicket.isQUIC || quicTicket != nil {
		t.Fatalf("ticket reached the wrong callback: %v", err)
	}
	c.Abort()
	if c.ctx != nil || c.GetExData() != nil || q.ctx != ctx || q.GetExData() != &quicTicket {
		t.Fatal("releasing TCP connection also released QUIC's context")
	}
	if err := q.processNewSessionTicket(ticket); err != nil || quicTicket == nil || !quicTicket.isQUIC || tcpTicket.isQUIC {
		t.Fatalf("closing TCP affected QUIC ticket processing: %v", err)
	}
	q.Abort()
	if q.ctx != nil || q.GetExData() != nil {
		t.Fatal("QUIC connection retained SSL_CTX after close")
	}
}
