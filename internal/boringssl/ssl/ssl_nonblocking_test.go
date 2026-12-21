package ssl

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
)

// A bounded BIO accepts exactly its remaining credit and then asks SSL_write
// to wait. No timer or operating-system socket is involved.
type boundedBIO struct {
	net.Conn
	credit int
	out    io.Writer
	err    error
}

func (b *boundedBIO) Write(p []byte) (int, error) {
	if cap(p) != len(p) {
		panic("write exposed unused record storage")
	}
	if b.credit == 0 {
		if b.err != nil {
			return 0, b.err
		}
		return 0, ErrWantWrite
	}
	if len(p) > b.credit {
		p = p[:b.credit]
	}
	b.credit -= len(p)
	return b.out.Write(p)
}

func (b *boundedBIO) Read(p []byte) (int, error) { return b.out.(io.Reader).Read(p) }

func BenchmarkNonBlockingSSLWrite(b *testing.B) {
	c := recordConn(b, 0x1301)
	bio := &boundedBIO{out: io.Discard}
	c.transport = bio
	p := make([]byte, 128*1024)
	b.SetBytes(int64(len(p)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		offset := 0
		for {
			bio.credit = 17 * 1024
			n, err := c.Write(p[offset:])
			offset += n
			if err == nil {
				break
			}
			if err != ErrWantWrite {
				b.Fatal(err)
			}
		}
		if offset != len(p) {
			b.Fatal(offset)
		}
	}
}

func TestNonBlockingRetryTimeout(t *testing.T) {
	c := recordConn(t, 0x1301)
	bio := &boundedBIO{out: new(bytes.Buffer), credit: 17 * 1024}
	c.transport = bio
	input := bytes.Repeat([]byte{19}, 2*maxPlainLength+1)
	data := bytes.Clone(input)
	n, err := c.Write(data)
	if n != 0 || !errors.Is(err, ErrWantWrite) || c.writeSeq != 2 || c.unreportedBytesWritten != maxPlainLength ||
		len(c.pendingWrite) == 0 || &c.pendingWrite[0] != &data[maxPlainLength] {
		t.Fatal(n, err, c.writeSeq)
	}
	bio.err = os.ErrDeadlineExceeded
	m, err := c.Write(data[n:])
	if n+m != maxPlainLength || !errors.Is(err, os.ErrDeadlineExceeded) ||
		len(c.pendingWrite) == 0 || &c.pendingWrite[0] == &data[n+m] {
		t.Fatal(m, err)
	}
	data[n+m] ^= 0xff
	bio.err = nil
	if _, err := c.Write(data[n+m:]); err != errBadWriteRetry {
		t.Fatal(err)
	}
	// Timeout returned the original buffer to the caller. Once the new
	// slice is accepted, WANT_WRITE must pin that slice again.
	if n, err := c.Write(input[n+m:]); n != 0 || err != ErrWantWrite {
		t.Fatal(n, err)
	}
	if _, err := c.Write(bytes.Clone(input[n+m:])); err != errBadWriteRetry {
		t.Fatal("accepted a second buffer after WANT_WRITE", err)
	}
	bio.credit = 4 * maxPlainLength
	if n, err := c.Write(input[n+m:]); n != maxPlainLength+1 || err != nil || c.writeSeq != 3 {
		t.Fatal(n, err, c.writeSeq)
	}
	if _, err := io.ReadFull(c, data); err != nil || !bytes.Equal(data, input) {
		t.Fatal(err)
	}
}

func TestNonBlockingWriteOwnership(t *testing.T) {
	for _, abort := range []bool{false, true} {
		c := recordConn(t, 0x1301)
		bio := &boundedBIO{out: new(bytes.Buffer), credit: 17 * 1024}
		c.transport = bio
		data := bytes.Repeat([]byte{31}, 4*maxPlainLength+3)
		if n, err := c.Write(data); n != 0 || err != ErrWantWrite {
			t.Fatal(n, err)
		}
		if c.writeBuffer.storage == nil || len(c.writeBuffer.data) == 0 {
			t.Fatal("pending record lost its ciphertext")
		}
		if n, err := c.Write(data[:maxPlainLength-1]); n != 0 || err != SSL_R_BAD_LENGTH {
			t.Fatal(n, err)
		}
		if n, err := c.Write(bytes.Clone(data)); n != 0 || err != errBadWriteRetry {
			t.Fatal(n, err)
		}
		if c.writeSeq != 2 || c.unreportedBytesWritten != maxPlainLength {
			t.Fatal(c.writeSeq, c.unreportedBytesWritten)
		}
		if abort {
			if n := c.Abort(); n != maxPlainLength {
				t.Fatal(n)
			}
			if c.pendingWrite != nil || c.writeBuffer.data != nil || c.writeBuffer.storage != nil || c.pendingWriteCopied || c.unreportedBytesWritten != 0 {
				t.Fatal("aborted write retained input")
			}
			if _, err := c.Write(data); err != net.ErrClosed {
				t.Fatal(err)
			}
			continue
		}
		for i := 0; ; i++ {
			if i > 100 {
				t.Fatal("stuck retry")
			}
			bio.credit = 1024
			n, err := c.Write(data)
			if err == nil {
				if n != len(data) || c.writeSeq != 5 || c.unreportedBytesWritten != 0 || c.pendingWriteCopied {
					t.Fatal(n, c.writeSeq)
				}
				if c.writeBuffer.storage != nil || c.writeBuffer.data != nil {
					t.Fatal("flushed write retained storage")
				}
				break
			}
			if n != 0 || err != ErrWantWrite {
				t.Fatal(n, err)
			}
		}
		got := make([]byte, len(data))
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, data) {
			t.Fatal(err)
		}
	}
}

func TestWriteAfterLocalFatalAlert(t *testing.T) {
	for _, credit := range []int{0, 1, 24} {
		c := recordConn(t, 0x1301)
		c.transport = &boundedBIO{out: io.Discard, credit: credit}
		c.sendAlert(alertFatal, SSL_AD_BAD_RECORD_MAC)
		pending := bytes.Clone(c.writeBuffer.data)
		for i := 0; i < 2; i++ {
			if n, err := c.Write([]byte{1}); n != 0 || err != SSL_R_PROTOCOL_IS_SHUTDOWN {
				t.Fatalf("credit %d, write %d after fatal alert: %d, %v", credit, i, n, err)
			}
		}
		if !bytes.Equal(pending, c.writeBuffer.data) {
			t.Fatal("write after shutdown discarded pending alert")
		}
		c.Abort()
		if _, err := c.Write([]byte{1}); err != net.ErrClosed {
			t.Fatalf("write after abort: %v", err)
		}
	}
}
