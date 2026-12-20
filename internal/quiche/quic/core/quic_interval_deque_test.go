package core

import (
	"bytes"
	"testing"
)

func TestIntervalDequeCachedIterator(t *testing.T) {
	// Reproduce the ascending, skipped and missing lookups in the
	// QuicIntervalDeque example, then force the container to wrap.
	var d quicIntervalDeque
	d.popFront()
	d.pushBack(newBufferedSliceInlining(nil, 0))
	if !d.empty() || d.cacheValid {
		t.Fatal("empty slice queued")
	}
	for _, span := range []interval{{0, 10}, {20, 25}, {25, 30}} {
		d.pushBack(newBufferedSliceInlining(make([]byte, span.length()), span.lo))
	}
	it := d.dataAt(0)
	if it != d.dataBegin() || it.value().offset != 0 || d.cachedIndex != 0 || !d.cacheValid {
		t.Fatal("begin")
	}
	it.advance()
	if d.dataAt(20) != it || d.dataAt(15) != d.dataEnd() || d.cachedIndex != 1 {
		t.Fatal("hole lookup moved hint")
	}
	it = d.dataAt(25)
	if it.index != 2 || d.cachedIndex != 2 || d.dataAt(0).index != 0 || d.cachedIndex != 2 {
		t.Fatal("off-by-one lookup")
	}
	it.advance()
	it.advance()
	if d.cacheValid || it != d.dataEnd() || d.dataAt(0) != d.dataBegin() || d.cacheValid {
		t.Fatal("lookup after end populated hint")
	}
	d.popFront()
	d.popFront()
	d.pushBack(newBufferedSliceInlining([]byte("foo"), 35))
	d.pushBack(newBufferedSliceInlining([]byte("bar"), 38))
	if d.cachedIndex != 1 || !d.cacheValid || d.dataAt(30) != d.dataEnd() || d.dataAt(41) != d.dataEnd() || d.dataAt(38).index != 2 {
		t.Fatal("wrapped lookup")
	}
	d.popFront()
	if d.cachedIndex != 1 || string(d.dataAt(35).value().slice.view()) != "foo" {
		t.Fatal("hint after pop")
	}
}

func TestInlinedStringViewTagAndRelocation(t *testing.T) {
	for _, n := range []int{0, 1, 14, 15, 16, 255, 1024} {
		source := bytes.Repeat([]byte{0xab}, n)
		v := newQuicInlinedStringView(source)
		if v.isInlined() != (n <= 15) || v.size() != n || !bytes.Equal(v.view(), source) || cap(v.view()) != n {
			t.Fatal("size", n)
		}
		copyOfView := v
		if n != 0 {
			source[0] = 0xcd
			if n <= 15 {
				if copyOfView.view()[0] != 0xab || &copyOfView.view()[0] == &v.view()[0] || v.lastByte() != byte(n) {
					t.Fatal("inline", n)
				}
			} else if &copyOfView.view()[0] != &source[0] || v.lastByte() != 0xff {
				t.Fatal("external", n)
			}
		}
		v.clear()
		if !v.empty() || v.data() != nil || v.external != nil || copyOfView.size() != n {
			t.Fatal("clear", n)
		}
	}
}
