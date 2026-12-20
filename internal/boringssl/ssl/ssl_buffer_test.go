package ssl

import (
	"bytes"
	"io"
	"net"
	"testing"
)

// Make the TLS record available in stages, including only part of its
// five-byte header. The transport must never see unrelated buffer capacity.
type fragmentedBIO struct {
	net.Conn
	input   []byte
	readErr error
}

func (b *fragmentedBIO) Read(p []byte) (int, error) {
	if cap(p) != len(p) {
		panic("read exposed unused storage")
	}
	if len(p) > recordHeaderLength {
		for _, v := range p {
			if v != 0 {
				panic("new record exposed data from another record")
			}
		}
	}
	if len(b.input) == 0 {
		if b.readErr != nil {
			return 0, b.readErr
		}
		return 0, ErrWantRead
	}
	n := copy(p, b.input)
	b.input = b.input[n:]
	return n, nil
}

func TestAbortBothRecordDirections(t *testing.T) {
	for i := 0; i < 40; i++ {
		c := recordConn(t, 0x1301)
		input := bytes.Repeat([]byte{byte(i + 1)}, maxPlainLength)
		c.transport = &fragmentedBIO{input: sealForTest(t, c, recordApplicationData, input)}
		if err := c.Peek(); err != nil || c.readBuffer.storage == nil || !bytes.Equal(c.pendingAppData, input) {
			t.Fatal("peek lost record", err)
		}
		c.transport = &boundedBIO{out: io.Discard, credit: 5}
		if n, err := c.Write(input); n != 0 || err != ErrWantWrite || c.writeBuffer.storage == nil {
			t.Fatal(n, err)
		}
		if c.readBuffer.storage == c.writeBuffer.storage || !bytes.Equal(c.pendingAppData, input) {
			t.Fatal("write reused live plaintext")
		}
		if n := c.Abort(); n != 0 || c.readBuffer.storage != nil || c.writeBuffer.storage != nil ||
			c.pendingAppData != nil || c.pendingWrite != nil || c.readBuffer.data != nil || c.writeBuffer.data != nil {
			t.Fatal("aborted socket retained buffers")
		}
		if err := c.Peek(); err != net.ErrClosed {
			t.Fatal(err)
		}
	}
}

func TestReadRecordStorage(t *testing.T) {
	for _, id := range []uint16{0x1301, 0x1303, 0xc02f, 0xc013} {
		c := recordConn(t, id)
		raw := new(fragmentedBIO)
		c.transport = raw
		for _, size := range []int{maxPlainLength, 2, maxPlainLength} {
			input := bytes.Repeat([]byte{0x75}, size)
			wire := sealForTest(t, c, recordApplicationData, input)
			if err := c.Peek(); err != ErrWantRead || c.readBuffer.data != nil || c.readBuffer.storage != nil {
				t.Fatal("idle socket retained a record", err)
			}
			raw.input = wire[:4]
			if err := c.Peek(); err != ErrWantRead || len(c.readBuffer.data) != 4 || &c.readBuffer.data[0] != &c.readBuffer.inlineBuf[0] {
				t.Fatal("header did not use inline storage", err)
			}
			raw.input = wire[4:7]
			if err := c.Peek(); err != ErrWantRead || !bytes.Equal(c.readBuffer.data, wire[:7]) {
				t.Fatal("lost partial ciphertext", err)
			}
			if cap(c.readBuffer.data) != len(wire) || (c.readBuffer.storage != nil) != (size == maxPlainLength) {
				t.Fatalf("length %d: capacity %d, pooled=%v", len(wire), cap(c.readBuffer.data), c.readBuffer.storage != nil)
			}
			raw.input = wire[7:]
			if err := c.Peek(); err != nil || !bytes.Equal(c.pendingAppData, input) {
				t.Fatal("peek lost plaintext", err)
			}
			storage := c.readBuffer.storage
			out := make([]byte, size)
			if n, err := c.Read(out[:1]); n != 1 || err != nil || c.readBuffer.storage != storage || len(c.pendingAppData) != size-1 {
				t.Fatal("partial read released pending data", n, err)
			}
			if n, err := c.Read(out[1:]); n != size-1 || err != nil || !bytes.Equal(out, input) {
				t.Fatal("partial read lost plaintext", n, err)
			}
			if c.pendingAppData != nil || c.readBuffer.storage != nil || c.readBuffer.data != nil {
				t.Fatal("consumed record retained storage")
			}
		}
	}
}

func TestRecordStorageOnError(t *testing.T) {
	c := recordConn(t, 0x1301)
	raw := &boundedBIO{out: new(bytes.Buffer), credit: 1, err: io.ErrClosedPipe}
	c.transport = raw
	if n, err := c.Write(make([]byte, maxPlainLength)); n != 0 || err != io.ErrClosedPipe {
		t.Fatal(n, err)
	}
	if c.writeBuffer.data != nil || c.writeBuffer.storage != nil {
		t.Fatal("permanent write failure retained storage")
	}

	c = recordConn(t, 0x1301)
	c.transport = raw
	wire := sealForTest(t, c, recordApplicationData, make([]byte, maxPlainLength))
	raw.out = bytes.NewBuffer(wire[:len(wire)-1])
	if err := c.Peek(); err != io.ErrUnexpectedEOF {
		t.Fatal(err)
	}
	if c.readBuffer.storage != nil || c.readBuffer.data != nil {
		t.Fatal("truncated ciphertext retained storage")
	}
}

// SocketBIOAdapter may report a write failure while its socket read is
// pending. As in ssl_read_buffer_extend_to, a failed BIO_read keeps the
// partial record. Completion of the earlier socket read can still win.
func TestBIOReadAfterWriteError(t *testing.T) {
	payload := []byte("0123456789")
	for cut := 0; ; cut++ {
		c := recordConn(t, 0x1301)
		wire := sealForTest(t, c, recordApplicationData, payload)
		if cut == len(wire) {
			break
		}
		raw := &fragmentedBIO{input: wire[:cut], readErr: io.ErrClosedPipe}
		c.transport = raw
		if err := c.Peek(); err != io.ErrClosedPipe {
			t.Fatalf("cut %d: peek returned %v", cut, err)
		}
		out := make([]byte, len(payload))
		if n, err := c.Read(out); n != 0 || err != io.ErrClosedPipe {
			t.Fatalf("cut %d: write error returned %d, %v", cut, n, err)
		}
		raw.input = wire[cut:]
		if n, err := c.Read(out); n != len(payload) || err != nil || !bytes.Equal(out, payload) {
			t.Fatalf("cut %d: late read returned %d, %v, %x", cut, n, err, out)
		}
		if n, err := c.Read(out); n != 0 || err != io.ErrClosedPipe {
			t.Fatalf("cut %d: missing write error after data: %d, %v", cut, n, err)
		}
		raw.readErr = io.EOF
		if n, err := c.Read(out); n != 0 || err != io.EOF {
			t.Fatalf("cut %d: later read error returned %d, %v", cut, n, err)
		}
	}
}
