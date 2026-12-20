package base

import "testing"

func TestLRUCacheOrderAndIterators(t *testing.T) {
	if NewLRUCache[int, int](0).Put(0, 0) != nil {
		t.Fatal("inserted into a disabled cache")
	}
	c := NewLRUCache[int, string](3)
	a, b, z := c.Put(1, "a"), c.Put(2, "b"), c.Put(3, "c")
	if c.Peek(1) != a || c.Begin() != z || z.Next() != b || b.Next() != a || a.Next() != nil {
		t.Fatal("Peek changed iteration order")
	}
	if c.Get(1) != a || c.Begin() != a || a.Next() != z {
		t.Fatal("Get did not move the existing entry")
	}
	c.Put(3, "replacement")
	if c.Size() != 3 || c.Begin().Value != "replacement" || c.Begin().Next() != a {
		t.Fatal("replacement changed cache size or lost a neighbor")
	}
	c.Put(4, "d")
	if c.Get(2) != nil || c.Size() != 3 {
		t.Fatal("did not evict the oldest item")
	}
	for it := c.Begin(); it != nil; {
		next := it.Next()
		it = c.Erase(it)
		if it != next {
			t.Fatal("Erase did not return the next iterator")
		}
	}
	if !c.Empty() || c.Begin() != nil {
		t.Fatal("iteration did not remove every item")
	}
	c.Put(9, "i")
	c.Clear()
	if c.Get(9) != nil || !c.Empty() || c.Size() != 0 {
		t.Fatal("Clear retained an entry")
	}
}
