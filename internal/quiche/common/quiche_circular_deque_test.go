package common

import "testing"

func TestCircularDequeCapacityAndWrap(t *testing.T) {
	var d QuicheCircularDeque[int]
	if !d.Empty() || d.Size() != 0 || d.Capacity() != 0 {
		t.Fatal("nonempty initial deque")
	}
	for i := 1; i <= 3; i++ {
		d.PushBack(i)
	}
	if d.Capacity() != 3 || len(d.data) != 4 || *d.Front() != 1 || *d.Back() != 3 {
		t.Fatal("initial growth")
	}
	d.PopFront()
	d.PushBack(4)
	if d.end != 0 || *d.Back() != 4 || d.data[0] != 0 {
		t.Fatal("back and destruction at wrap")
	}
	d.PopFront()
	d.PushBack(5)
	if *d.At(0) != 3 || *d.At(2) != 5 || d.Size() != 3 {
		t.Fatal("wrapped access")
	}
	d.PushBack(6)
	if d.begin != 0 || d.end != 4 || d.Capacity() != 6 {
		t.Fatal("wrapped relocation")
	}
	for i := 0; i < 4; i++ {
		if *d.At(i) != i+3 {
			t.Fatal("relocated index", i)
		}
	}
	for i := 7; i <= 19; i++ {
		d.PushBack(i)
	}
	if d.Capacity() != 18 {
		t.Fatal("growth before 1.25 factor", d.Capacity())
	}
	d.PushBack(20)
	d.PushBack(21)
	if d.Capacity() != 22 {
		t.Fatal("1.25 growth", d.Capacity())
	}
	for !d.Empty() {
		d.PopFront()
	}
	buf := &d.data[0]
	for i := 0; i < 1000; i++ {
		d.PushBack(i)
		d.PopFront()
	}
	if d.Capacity() != 22 || &d.data[0] != buf {
		t.Fatal("capacity discarded on pop")
	}
}

func TestCircularDequeFrontInsertionAndBackRemoval(t *testing.T) {
	var d QuicheCircularDeque[int]
	d.PushFront(3)
	d.PushFront(2)
	d.PushBack(4)
	d.PushFront(1)
	if d.Capacity() != 6 || d.Size() != 4 || d.begin != 6 || *d.Front() != 1 || *d.Back() != 4 {
		t.Fatal("front growth", d)
	}
	for i := 4; i > 0; i-- {
		if *d.Back() != i {
			t.Fatal("unexpected element", i)
		}
		d.PopBack()
		if d.data[d.end] != 0 {
			t.Fatal("stale element")
		}
	}
	if !d.Empty() || d.end != 6 {
		t.Fatal("back wrap", d)
	}
}

func TestCircularDequeClearRetainsCapacity(t *testing.T) {
	var d QuicheCircularDeque[*int]
	d.Clear()
	for i := 0; i < 2; i++ {
		d.PushBack(&i)
	}
	d.PopFront()
	d.PushBack(new(int))
	d.PushBack(new(int))
	if d.begin <= d.end {
		t.Fatal("expected wrapped queue")
	}
	buf := &d.data[0]
	d.Clear()
	if !d.Empty() || d.begin != 0 || d.end != 0 || &d.data[0] != buf {
		t.Fatal("clear should reset indices and retain capacity")
	}
	for _, p := range d.data {
		if p != nil {
			t.Fatal("cleared queue retained a pointer")
		}
	}
	d.PushFront(new(int))
	d.PushBack(new(int))
	if d.Size() != 2 || &d.data[0] != buf {
		t.Fatal("buffer was not reused")
	}
}

func TestCircularDequeReserve(t *testing.T) {
	var d QuicheCircularDeque[int]
	d.Reserve(3)
	d.PushBack(1)
	d.PushBack(2)
	d.PushBack(3)
	d.PopFront()
	d.PushBack(4)
	first := d.Front()
	d.Reserve(2)
	d.Reserve(3)
	if d.Capacity() != 3 || d.Front() != first {
		t.Fatal("relocated despite sufficient capacity")
	}
	d.Reserve(64)
	if d.Capacity() != 64 || len(d.data) != 65 || d.Size() != 3 || *d.Front() != 2 || *d.At(1) != 3 || *d.Back() != 4 {
		t.Fatal("incorrect wrapped reservation")
	}
	for d.Size() < d.Capacity() {
		d.PushBack(5)
	}
	d.PushBack(6)
	if d.Capacity() != 80 || *d.Back() != 6 {
		t.Fatal("reserved capacity grew incorrectly")
	}
}
