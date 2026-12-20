package base

import "testing"

func TestDrainableIOBufferPrefixAndRewind(t *testing.T) {
	original := []byte("abcdef trailer")
	b := NewDrainableIOBuffer(original[:6])
	b.DidConsume(2)
	if string(b.Data()) != "cdef" || b.BytesRemaining() != 4 || b.BytesConsumed() != 2 || cap(b.Data()) != 4 {
		t.Fatal(string(b.Data()), b.BytesRemaining(), b.BytesConsumed(), cap(b.Data()))
	}
	b.Data()[0] = 'X'
	b.DidConsume(4)
	if b.BytesRemaining() != 0 || b.BytesConsumed() != 6 {
		t.Fatal("not fully consumed")
	}
	b.SetOffset(1)
	if string(b.Data()) != "bXdef" || original[2] != 'X' {
		t.Fatal("failed to rewind borrowed bytes")
	}
	for _, n := range []int{-1, 7} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("offset %d did not fail", n)
				}
			}()
			b.SetOffset(n)
		}()
		if b.BytesConsumed() != 1 {
			t.Fatal("invalid offset changed cursor")
		}
	}
	var empty DrainableIOBuffer
	empty.DidConsume(0)
	if empty.BytesRemaining() != 0 || empty.Data() != nil {
		t.Fatal("zero-length buffer")
	}
}

func TestGrowableIOBufferResizeAndOffset(t *testing.T) {
	var b GrowableIOBuffer
	check := func(before, remaining string) {
		t.Helper()
		if b.Capacity() != len(before)+len(remaining) || b.Offset() != len(before) || b.RemainingCapacity() != len(remaining) {
			t.Fatal("capacity, offset, remaining", b.Capacity(), b.Offset(), b.RemainingCapacity())
		}
		checkView := func(view string, got []byte, expected string) {
			t.Helper()
			if string(got) != expected || cap(got) != len(expected) {
				t.Fatalf("%s = %q (capacity %d), want %q", view, got, cap(got), expected)
			}
		}
		checkView("before", b.SpanBeforeOffset(), before)
		checkView("data", b.Data(), remaining)
		checkView("all", b.Everything(), before+remaining)
	}

	check("", "")
	b.SetCapacity(7)
	copy(b.Data(), "abcdefg")
	b.SetOffset(5)
	check("abcde", "fg")
	b.SetCapacity(10)
	check("abcde", "fg\x00\x00\x00")
	b.SetCapacity(3)
	check("abc", "")
	b.SetCapacity(7)
	check("abc", "\x00\x00\x00\x00")
	copy(b.Data(), "tail")
	b.SetOffset(0)
	check("", "abctail")
	b.SetCapacity(0)
	check("", "")
}
