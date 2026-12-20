package ssl

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
)

type socketBIOTestTransport struct {
	net.Conn
	buf       bytes.Buffer
	readCalls int
	sizes     []int
}

func (c *socketBIOTestTransport) Read(p []byte) (int, error) {
	c.readCalls++
	if len(p) != defaultOpenSSLBufferSize {
		return 0, io.ErrShortBuffer
	}
	if !bytes.Equal(p, make([]byte, len(p))) {
		return 0, io.ErrUnexpectedEOF
	}
	n, err := c.buf.Read(p)
	if err == nil && c.buf.Len() == 0 {
		err = os.ErrDeadlineExceeded
	}
	return n, err
}
func (c *socketBIOTestTransport) Write(p []byte) (int, error) {
	c.sizes = append(c.sizes, len(p))
	return c.buf.Write(p)
}

func (c *socketBIOTestTransport) ReadIfReady(p []byte, _ func(error)) (int, error) { return c.Read(p) }
func (c *socketBIOTestTransport) WriteAsync(p []byte, _ func(int, error)) (int, error) {
	return c.Write(p)
}
func (c *socketBIOTestTransport) SetReadDeadline(time.Time) error { return nil }

func TestSocketBIOAdapter(t *testing.T) {
	raw := &socketBIOTestTransport{}
	c := newSocket(raw)
	bio := c.bio
	data := bytes.Repeat([]byte{0x77}, 2*defaultOpenSSLBufferSize+3)
	for p := data; len(p) != 0; {
		n, err := bio.Write(p)
		if n == 0 || n > defaultOpenSSLBufferSize || err != nil {
			t.Fatal(n, err)
		}
		p = p[n:]
	}
	if len(raw.sizes) != 3 || raw.sizes[0] != defaultOpenSSLBufferSize || raw.sizes[1] != defaultOpenSSLBufferSize || raw.sizes[2] != 3 {
		t.Fatalf("write chunks %v", raw.sizes)
	}
	got := make([]byte, len(data))
	if n, err := bio.Read(got[:5]); err != nil || n != 5 || !bio.hasPendingReadData() {
		t.Fatal(n, err)
	}
	if n, err := bio.Read(got[5:]); err != nil || n != defaultOpenSSLBufferSize-5 || bio.hasPendingReadData() || bio.readBuffer != nil {
		t.Fatal(n, err)
	}
	if raw.readCalls != 1 {
		t.Fatal("crossed BIO buffer boundary")
	}
	if _, err := io.ReadFull(bio, got[defaultOpenSSLBufferSize:]); err != nil || !bytes.Equal(got, data) {
		t.Fatal(err)
	}
	if _, err := bio.Read(got); err != os.ErrDeadlineExceeded || raw.readCalls != 3 {
		t.Fatalf("lost deferred transport error: %v", err)
	}
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := bio.Read(got); err != io.EOF || raw.readCalls != 4 {
		t.Fatalf("failed to resume read: %v", err)
	}
}

type splitRecordsConn struct {
	net.Conn
	cut     int
	enabled atomic.Bool
	calls   atomic.Int32
	pending []byte
}

func (c *splitRecordsConn) Read(b []byte) (int, error) {
	if !c.enabled.Load() {
		return c.Conn.Read(b)
	}
	if c.calls.Add(1) == 1 {
		// Combine two real TLS records in one socket read, apart from the
		// requested suffix of the second record. This removes kernel timing
		// and packet coalescing from the regression.
		n := 0
		for i := 0; i < 2; i++ {
			if _, err := io.ReadFull(c.Conn, b[n:n+5]); err != nil {
				return 0, err
			}
			size := int(binary.BigEndian.Uint16(b[n+3:])) + 5
			if size > len(b)-n {
				return 0, io.ErrShortBuffer
			}
			if _, err := io.ReadFull(c.Conn, b[n+5:n+size]); err != nil {
				return 0, err
			}
			if i == 1 {
				if c.cut > size {
					return 0, io.ErrUnexpectedEOF
				}
				c.pending = bytes.Clone(b[n+c.cut : n+size])
				return n + c.cut, nil
			}
			n += size
		}
	}
	if len(c.pending) > 0 {
		n := copy(b, c.pending)
		c.pending = c.pending[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}

func TestSocketBIOReadReference(t *testing.T) {
	referenceDir(t)
	keys := generateCertificate(t, false)
	const secondSize = 5 + 4 + 1 + 16
	cuts := []int{0, 1, 4, 5, 6, 13, secondSize - 1, secondSize}
	server := launchServer(t, keys, serverSetup{13, bssl.GroupX25519, "0x1301", "h2", "coalesce", len(cuts)})
	for _, cut := range cuts {
		t.Run(strconv.Itoa(cut), func(t *testing.T) {
			raw := server.dial(t)
			client := testClientContext(t, keys.roots)
			split := &splitRecordsConn{Conn: raw, cut: cut}
			conn := client.tlsConfig(split, "proxy.example", 443, false).Conn
			if err := conn.connectWithoutAutomaticPeek(); err != nil {
				t.Fatal(err)
			}
			split.enabled.Store(true)
			defer conn.Close()
			conn.postHandshakePeek()
			var buf [64]byte
			n, err := conn.Read(buf[:])
			if err != nil || n < 10 || (cut == 0 || cut == secondSize) && split.calls.Load() != 1 {
				t.Fatalf("first read n=%d err=%v transport reads=%d", n, err, split.calls.Load())
			}
			checkMetadata(t, buf[:10], bssl.TLS13, 0x1301, bssl.GroupX25519, false, false, false, false)
			if cut == secondSize {
				if n != 14 || string(buf[10:n]) != "next" {
					t.Fatalf("second record not coalesced: %x", buf[:n])
				}
			} else {
				if n != 10 {
					t.Fatal("second record read before available")
				}
				n, err = conn.Read(buf[:])
				if err != nil || n != 4 || string(buf[:n]) != "next" || split.calls.Load() != 2 {
					t.Fatalf("second read n=%d err=%v transport reads=%d", n, err, split.calls.Load())
				}
			}
			if err := conn.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Read(buf[:]); err != io.EOF {
				t.Fatal(err)
			}
		})
	}
	if err := server.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestSocketBIOConcurrentReference(t *testing.T) {
	referenceDir(t)
	credentials := generateCertificate(t, false)
	for _, tc := range []serverSetup{
		{12, bssl.GroupX25519, "ECDHE-ECDSA-AES128-GCM-SHA256", "h2", "-", 1},
		{13, bssl.GroupX25519, "0x1301", "h2", "update", 1},
	} {
		t.Run(strconv.Itoa(tc.version), func(t *testing.T) {
			s := launchServer(t, credentials, tc)
			client := testClientContext(t, credentials.roots)
			conn, err := client.Connect(context.Background(), s.dial(t), "proxy.example", 443)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			var metadata [10]byte
			if _, err := io.ReadFull(conn, metadata[:]); err != nil {
				t.Fatal(err)
			}
			past := time.Now().Add(-time.Second)
			future := time.Now().Add(5 * time.Second)
			if err := conn.SetReadDeadline(past); err != nil {
				t.Fatal(err)
			}
			if n, err := conn.Read(metadata[:]); n != 0 || !os.IsTimeout(err) {
				t.Fatalf("read deadline: %d %v", n, err)
			}
			if err := conn.SetReadDeadline(future); err != nil {
				t.Fatal(err)
			}
			if err := conn.SetWriteDeadline(past); err != nil {
				t.Fatal(err)
			}
			payload := bytes.Repeat([]byte{0x72}, 65535)
			if n, err := conn.Write(payload); n != 0 || !os.IsTimeout(err) {
				t.Fatalf("write deadline: %d %v", n, err)
			}
			if err := conn.SetWriteDeadline(future); err != nil {
				t.Fatal(err)
			}
			// All writers send identical data, so the first successful write also
			// retries the timed-out fragment, including a pending KeyUpdate reply.
			const parallel = 4
			type result struct {
				n   int
				err error
			}
			readers, writers := make(chan result, parallel), make(chan result, parallel)
			for i := 0; i < parallel; i++ {
				go func() {
					data, err := io.ReadAll(conn)
					if bytes.Count(data, []byte{0x72}) != len(data) {
						err = io.ErrUnexpectedEOF
					}
					readers <- result{len(data), err}
				}()
				go func() {
					n, err := conn.Write(payload)
					writers <- result{n, err}
				}()
			}
			for i := 0; i < parallel; i++ {
				r := <-writers
				if r.err != nil || r.n != len(payload) {
					t.Fatalf("write failed %d %v", r.n, r.err)
				}
			}
			if err := conn.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			total := 0
			for i := 0; i < parallel; i++ {
				r := <-readers
				if r.err != nil {
					t.Fatal(r.err)
				}
				total += r.n
			}
			if total != parallel*len(payload) {
				t.Fatalf("echo length %d", total)
			}
			if err := s.cmd.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestObserveIdleTransport(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	until := time.Now().Add(2 * time.Second)
	_ = a.SetDeadline(until)
	_ = b.SetDeadline(until)
	conn := newSocket(a)
	defer conn.Close()
	conn.completedConnect, conn.peekComplete = true, true
	waitForRead := func() {
		conn.mu.Lock()
		defer conn.mu.Unlock()
		for conn.bio.reading {
			conn.changed.Wait()
		}
	}
	conn.ObserveIdleTransport()
	conn.ObserveIdleTransport()
	if !conn.IsConnectedAndIdle() || !conn.readMu.TryLock() {
		t.Fatal("idle probe reported pending user data or reserved the user read lock")
	}
	conn.readMu.Unlock()
	if n, err := b.Write([]byte{0xa2}); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	waitForRead()
	if !conn.IsConnected() || conn.IsConnectedAndIdle() || !conn.bio.hasPendingReadData() {
		t.Fatal("idle probe did not preserve pending ciphertext")
	}
	var next [1]byte
	if n, err := conn.bio.Read(next[:]); n != 1 || err != nil || next[0] != 0xa2 {
		t.Fatalf("lost ciphertext: %x %v", next, err)
	}
	conn.ObserveIdleTransport()
	_ = b.Close()
	waitForRead()
	if conn.IsConnected() || conn.IsConnectedAndIdle() {
		t.Fatal("closed transport reported data")
	}
	if n, err := conn.bio.Read(next[:]); n != 0 || err != io.EOF {
		t.Fatalf("deferred EOF: %d %v", n, err)
	}
}
