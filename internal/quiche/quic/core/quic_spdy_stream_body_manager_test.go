package core

import "testing"

func TestReadBodyVectorAndTrailingBytes(t *testing.T) {
	var m StreamBodyManager
	m.OnBody([]byte("abc"))
	m.OnNonBody(5)
	m.OnBody([]byte("defgh"))
	m.OnNonBody(9)
	var a, b, c [2]byte
	n := -1
	if credit := m.ReadBody(nil, &n); credit != 0 || n != 0 || m.ReadableBytes() != 8 {
		t.Fatal("empty iovec changed body")
	}
	if credit := m.ReadBody([][]byte{nil, a[:], b[:], nil, c[:]}, &n); n != 6 || credit != 11 ||
		string(a[:]) != "ab" || string(b[:]) != "cd" || string(c[:]) != "ef" {
		t.Fatalf("read %d, credit %d, vectors %q %q %q", n, credit, a, b, c)
	}
	vec := make([][]byte, 1)
	if n := m.PeekBody(vec); n != 1 || string(vec[0]) != "gh" {
		t.Fatalf("remaining body %q", vec)
	}
	if m.OnBodyConsumed(1) != 1 || m.OnBodyConsumed(1) != 10 {
		t.Fatal("trailing non-body credit did not follow the last byte")
	}
	if n := m.PeekBody(vec); n != 0 || vec[0] != nil {
		t.Fatal("empty body retained a stale view")
	}
	if m.TotalBodyBytesReceived() != 8 || m.ReadableBytes() != 0 {
		t.Fatal("received byte count changed during consumption")
	}
}

func TestBodyFragmentsWrapAndClear(t *testing.T) {
	var m StreamBodyManager
	src := []byte("abcdefg")
	for i := 0; i < 3; i++ {
		m.OnBody(src[i : i+1])
		m.OnNonBody(uint64(i + 1))
	}
	if n := m.OnBodyConsumed(2); n != 5 {
		t.Fatalf("initial credit %d", n)
	}
	// Fill across the end of the deque, then grow while wrapped.
	for i := 3; i < len(src); i++ {
		m.OnBody(src[i : i+1])
		m.OnNonBody(uint64(i + 1))
	}
	var spans [5][]byte
	if n := m.PeekBody(spans[:]); n != len(spans) {
		t.Fatalf("got %d spans", n)
	}
	for i, b := range spans {
		if len(b) != 1 || &b[0] != &src[i+2] {
			t.Fatalf("fragment %d was copied or reordered", i)
		}
	}
	var dst [3]byte
	var read int
	if credit := m.ReadBody([][]byte{dst[:]}, &read); credit != 15 || read != 3 || string(dst[:]) != "cde" {
		t.Fatalf("read %d, credit %d, body %q", read, credit, dst)
	}
	m.Clear()
	if m.HasBytesToRead() || m.ReadableBytes() != 0 || m.TotalBodyBytesReceived() != 7 {
		t.Fatal("clear must retain only the cumulative body count")
	}
	if credit := m.OnNonBody(9); credit != 9 {
		t.Fatalf("stale credits after clear: %d", credit)
	}
	m.OnBody(src[:1])
	if credit := m.OnBodyConsumed(1); credit != 1 || m.TotalBodyBytesReceived() != 8 {
		t.Fatalf("first fragment after clear: credit %d", credit)
	}
}
