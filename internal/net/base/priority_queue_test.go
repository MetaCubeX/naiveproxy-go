package base

import "testing"

func TestPriorityQueuePointerRetainsInsertionPriority(t *testing.T) {
	type request struct{ priority uint32 }
	q := NewPriorityQueue[*request](5)
	low, high, last, first := &request{0}, &request{4}, &request{4}, &request{4}
	q.Insert(low, low.priority)
	position := q.Insert(high, high.priority)
	q.Insert(last, last.priority)
	q.InsertAtFront(first, first.priority)

	// The priority stored by Pointer is independent of the current value.
	high.priority = 0
	it := q.FirstMax()
	for i, want := range []*request{first, high, last, low} {
		if it.IsNull() || it.Value() != want {
			t.Fatalf("entry %d is out of order", i)
		}
		it = q.GetNextTowardsLastMin(it)
	}
	if !it.IsNull() || q.Size() != 4 {
		t.Fatal("expected four entries")
	}
	if q.Erase(position) != high {
		t.Fatal("erased the wrong request")
	}
	for _, want := range []*request{first, last, low} {
		if q.Erase(q.FirstMax()) != want {
			t.Fatal("an erased entry remained in the queue")
		}
	}
	if !q.Empty() || !q.FirstMax().IsNull() {
		t.Fatal("queue was not drained")
	}
}
