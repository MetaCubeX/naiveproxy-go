package base

import (
	"math/rand"
	"testing"
)

func TestCircularDequeCapacity(t *testing.T) {
	var d CircularDeque[int]
	if !d.Empty() || d.Size() != 0 || d.capacity() != 0 {
		t.Fatal("nonempty zero value")
	}
	// Fill, wrap around and expand with live entries on both sides of the split.
	for i := 0; i < 3; i++ {
		d.PushBack(i)
	}
	d.PopFront()
	d.PopFront()
	for i, want := range []int{3, 3, 4, 5, 6, 7, 8, 10} {
		d.PushBack(i + 3)
		if got := d.capacity(); got != want {
			t.Fatalf("size %d: capacity %d, want %d", d.Size(), got, want)
		}
	}
	for i := 0; i < d.Size(); i++ {
		if d.At(i) != i+2 {
			t.Fatalf("unexpected value %d at %d", d.At(i), i)
		}
	}
	// Erase never shrinks, even when removing the front half of a deque.
	for d.Size() > 5 {
		d.Erase(0)
	}
	if d.capacity() != 10 || d.Front() != 6 {
		t.Fatalf("erase: capacity %d, front %d", d.capacity(), d.Front())
	}
	for i, want := range []int{5, 5, 3, 3, 3} {
		d.PopFront()
		if d.capacity() != want || d.Size() != 4-i {
			t.Fatalf("pop %d: size %d, capacity %d, want %d", i, d.Size(), d.capacity(), want)
		}
	}
	d.PushBack(99)
	d.Clear()
	if !d.Empty() || d.buffer != nil || d.begin != 0 || d.end != 0 {
		t.Fatal("clear retained storage")
	}
}

func TestCircularDequeRetiredSlots(t *testing.T) {
	type entry struct {
		value    *int
		data     []byte
		producer any
	}
	var d CircularDeque[entry]
	var want []entry
	random := rand.New(rand.NewSource(154))
	for step := 0; step < 4096; step++ {
		op := random.Intn(10)
		switch {
		case len(want) == 0 || op < 5:
			id := step
			item := entry{&id, []byte{byte(id)}, &id}
			d.PushBack(item)
			want = append(want, item)
		case op < 7:
			d.PopFront()
			want = want[1:]
		default:
			i := random.Intn(len(want))
			d.Erase(i)
			want = append(want[:i], want[i+1:]...)
		}
		if d.Size() != len(want) || d.Empty() != (len(want) == 0) {
			t.Fatalf("step %d: size %d, want %d", step, d.Size(), len(want))
		}
		for i, w := range want {
			got := d.At(i)
			if got.value != w.value || got.producer != w.producer || &got.data[0] != &w.data[0] {
				t.Fatalf("step %d: entry %d changed", step, i)
			}
		}
		for i := d.Size(); i < len(d.buffer); i++ {
			slot := d.buffer[(d.begin+i)%len(d.buffer)]
			if slot.value != nil || slot.data != nil || slot.producer != nil {
				t.Fatalf("step %d: retired entry %d retained references", step, i)
			}
		}
	}
}
