package buf

import (
	"bytes"
	"math"
	"testing"
)

func TestReserveAndAppend(t *testing.T) {
	var b []byte
	if !Append(&b, nil) || b != nil {
		t.Fatal("empty append allocated")
	}
	for _, n := range []int{1, 3, 4, 5, 17, 2048, 65535} {
		prev := bytes.Clone(b)
		oldCap := cap(b)
		if !Reserve(&b, n) || !bytes.Equal(b, prev) {
			t.Fatal("lost bytes in Reserve", n)
		}
		want := oldCap
		if n > oldCap {
			want = (n + 3) / 3 * 4
		}
		if cap(b) != want {
			t.Fatalf("reserve %d got %d, want %d", n, cap(b), want)
		}
		block := bytes.Repeat([]byte{byte(n)}, n)
		if !Append(&b, block) || !bytes.Equal(b, append(prev, block...)) {
			t.Fatal("append", n)
		}
	}
	prev := bytes.Clone(b)
	for _, n := range []int{-1, math.MaxInt, math.MaxInt - 3} {
		if Reserve(&b, n) || !bytes.Equal(prev, b) {
			t.Fatal("invalid capacity", n)
		}
	}
}

// BUF_MEM_reserve calls OPENSSL_realloc on data. The caller may already
// have written part of a record in spare space before advancing length.
func TestReservePreservesPendingBytes(t *testing.T) {
	var buf []byte
	if !Append(&buf, []byte{1, 2}) || !Reserve(&buf, 5) {
		t.Fatal("initial allocation")
	}
	oldCap := cap(buf)
	pending := buf[len(buf):oldCap]
	for i := range pending {
		pending[i] = byte(3 + i)
	}
	if !Reserve(&buf, oldCap+1) || len(buf) != 2 ||
		!bytes.Equal(buf[len(buf):oldCap], pending) {
		t.Fatal("reallocation lost bytes in the reserved region")
	}
	buf = buf[:oldCap]
	if !Append(&buf, []byte{9}) || !bytes.Equal(buf, []byte{1, 2, 3, 4, 5, 6, 7, 8, 9}) {
		t.Fatalf("commit followed by append yielded %x", buf)
	}
}
