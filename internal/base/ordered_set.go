package base

import "sort"

// OrderedSet is the Go storage for small std::set values. Range visits
// elements in key order.
type OrderedSet[T interface{ Less(T) bool }] []T

func (s *OrderedSet[T]) Insert(value T) {
	items := *s
	i := sort.Search(len(items), func(i int) bool { return !items[i].Less(value) })
	if i < len(items) && !value.Less(items[i]) {
		return
	}
	items = append(items, value)
	copy(items[i+1:], items[i:])
	items[i] = value
	*s = items
}
