package tlscbc

import (
	"bytes"
	"crypto/aes"
	"crypto/sha1"
	"testing"
)

func testContext(t testing.TB, key []byte, encrypt bool) *Context {
	t.Helper()
	c, err := New(key, encrypt)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Exercise the exact buffer supplied by the record layer, including
// the prefix that is outside the encrypted data.
func (a *Context) sealForTest(dst, nonce, in, ad []byte) []byte {
	n := len(dst)
	total := n + len(in) + a.TagLen(len(in))
	if total > cap(dst) {
		buf := make([]byte, total)
		copy(buf, dst)
		dst = buf
	} else {
		dst = dst[:total]
	}
	written, err := a.SealInto(dst[n:], nonce, in, ad)
	if err != nil {
		panic(err)
	}
	return dst[:n+written]
}

func TestSealAndOpenInPlace(t *testing.T) {
	enc := testContext(t, make([]byte, sha1.Size+16), true)
	c := testContext(t, make([]byte, sha1.Size+16), false)
	iv, ad := make([]byte, aes.BlockSize), make([]byte, 11)
	const prefix = "prefix"
	for n := 0; n < 3*aes.BlockSize; n++ {
		plain := bytes.Repeat([]byte{0x42}, n)
		want := enc.sealForTest(nil, iv, plain, ad)
		out := make([]byte, len(prefix)+len(want)+1)
		copy(out, prefix)
		in := out[len(prefix) : len(prefix)+n]
		copy(in, plain)
		out[len(out)-1] = 0xaa
		sealed := enc.sealForTest(out[:len(prefix)], iv, in, ad)
		if string(sealed[:len(prefix)]) != prefix || !bytes.Equal(sealed[len(prefix):], want) || out[len(out)-1] != 0xaa {
			t.Fatalf("in-place seal damaged a buffer at length %d", n)
		}
		got, err := c.Open(sealed[:len(prefix)], iv, sealed[len(prefix):], ad)
		if err != nil || string(got[:len(prefix)]) != prefix || !bytes.Equal(got[len(prefix):], plain) {
			t.Fatalf("open at length %d: %v", n, err)
		}
		copy(sealed[len(prefix):], want)
		ad[0] ^= 1
		if _, err := c.Open(sealed[:len(prefix)], iv, sealed[len(prefix):], ad); err == nil ||
			string(sealed[:len(prefix)]) != prefix || !bytes.Equal(sealed[len(prefix):], make([]byte, len(want))) {
			t.Fatalf("authentication failure did not clear just the output at length %d", n)
		}
		ad[0] ^= 1
	}
}

func TestSealSeparateTag(t *testing.T) {
	c := testContext(t, make([]byte, sha1.Size+32), true)
	iv, ad := make([]byte, aes.BlockSize), make([]byte, 11)
	for n := 0; n <= 2*aes.BlockSize; n++ {
		in := bytes.Repeat([]byte{0x42}, n)
		want := c.sealForTest(nil, iv, in, ad)
		out := make([]byte, n)
		tag := bytes.Repeat([]byte{0xaa}, c.Overhead()+1)
		if _, err := c.sealV(out, tag[:c.TagLen(n)-1], iv, in, ad); err == nil {
			t.Fatalf("accepted a short tag buffer at length %d", n)
		}
		written, err := c.sealV(out, tag, iv, in, ad)
		if err != nil || written != c.TagLen(n) || tag[written] != 0xaa ||
			!bytes.Equal(out, want[:n]) || !bytes.Equal(tag[:written], want[n:]) {
			t.Fatalf("seal length %d, wrote %d, err %v", n, written, err)
		}
	}
}

func TestOpenClearsMalformedRecords(t *testing.T) {
	c := testContext(t, make([]byte, sha1.Size+16), false)
	iv, ad := make([]byte, aes.BlockSize), make([]byte, 11)
	for _, tc := range []struct {
		size   int
		iv, ad []byte
	}{
		{sha1.Size - 1, iv, ad},
		{2*aes.BlockSize - 1, iv, ad},
		{2 * aes.BlockSize, iv[:15], ad},
		{2 * aes.BlockSize, iv, ad[:10]},
	} {
		storage := bytes.Repeat([]byte{0xaa}, tc.size+2)
		in := storage[1 : 1+tc.size]
		if got, err := c.Open(storage[:1], tc.iv, in, tc.ad); err != errBadDecrypt || got != nil {
			t.Fatalf("malformed record returned %x, %v", got, err)
		}
		if storage[0] != 0xaa || !bytes.Equal(in, make([]byte, tc.size)) || storage[tc.size+1] != 0xaa {
			t.Fatalf("wrong cleared range for input size %d", tc.size)
		}
	}
}

func TestSealClearsFailedOutput(t *testing.T) {
	c := testContext(t, make([]byte, sha1.Size+16), true)
	in := make([]byte, 23)
	iv, ad := make([]byte, aes.BlockSize), make([]byte, 11)
	for _, n := range []int{0, len(in) - 1, len(in), len(in) + c.TagLen(len(in)) - 1} {
		buf := bytes.Repeat([]byte{0xaa}, n+2)
		if got, err := c.SealInto(buf[1:1+n], iv, in, ad); got != 0 || err == nil ||
			buf[0] != 0xaa || buf[n+1] != 0xaa || !bytes.Equal(buf[1:n+1], make([]byte, n)) {
			t.Fatalf("wrong cleared range, size %d", n)
		}
	}
}
