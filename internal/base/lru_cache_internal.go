// Copyright 2011 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/containers/lru_cache_internal.h in NaiveProxy v154.0.8037.49-5.

package base

import "container/list"

// LRUCache is ordered from most to least recently used. Its owner
// serializes access. The client only constructs bounded caches.
type LRUCache[K comparable, V any] struct {
	ordering list.List
	index    map[K]*LRUEntry[K, V]
	maxSize  int
}

// LRUEntry is an iterator to a key and its mutable value. The key must
// remain unchanged. Erasing the entry invalidates the iterator.
type LRUEntry[K comparable, V any] struct {
	Key   K
	Value V
	pos   *list.Element
}

func NewLRUCache[K comparable, V any](maxSize int) *LRUCache[K, V] {
	return &LRUCache[K, V]{maxSize: maxSize, index: make(map[K]*LRUEntry[K, V])}
}

func (c *LRUCache[K, V]) Put(key K, value V) *LRUEntry[K, V] {
	if iter := c.index[key]; iter != nil {
		c.Erase(iter)
	} else {
		if c.maxSize == 0 {
			return nil
		}
		c.shrinkToSize(c.maxSize - 1)
	}
	iter := &LRUEntry[K, V]{Key: key, Value: value}
	iter.pos = c.ordering.PushFront(iter)
	c.index[key] = iter
	return iter
}

func (c *LRUCache[K, V]) Get(key K) *LRUEntry[K, V] {
	iter := c.index[key]
	if iter == nil {
		return nil
	}
	c.ordering.MoveToFront(iter.pos)
	return iter
}

func (c *LRUCache[K, V]) Peek(key K) *LRUEntry[K, V] {
	return c.index[key]
}

func (c *LRUCache[K, V]) Erase(pos *LRUEntry[K, V]) *LRUEntry[K, V] {
	delete(c.index, pos.Key)
	next := pos.Next()
	c.ordering.Remove(pos.pos)
	return next
}

func (c *LRUCache[K, V]) shrinkToSize(newSize int) {
	for i := c.Size(); i > newSize; i-- {
		c.Erase(c.ordering.Back().Value.(*LRUEntry[K, V]))
	}
}

func (c *LRUCache[K, V]) Clear() {
	c.index = make(map[K]*LRUEntry[K, V])
	c.ordering.Init()
}

func (c *LRUCache[K, V]) Size() int { return len(c.index) }

func (c *LRUCache[K, V]) Begin() *LRUEntry[K, V] {
	if first := c.ordering.Front(); first != nil {
		return first.Value.(*LRUEntry[K, V])
	}
	return nil
}

func (iter *LRUEntry[K, V]) Next() *LRUEntry[K, V] {
	if next := iter.pos.Next(); next != nil {
		return next.Value.(*LRUEntry[K, V])
	}
	return nil
}

func (c *LRUCache[K, V]) Empty() bool { return c.ordering.Len() == 0 }
