// Copyright (c) 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/common/quiche_linked_hash_map.h in NaiveProxy v154.0.8037.49-5.

package common

// QuicheLinkedHashMap keeps entries in insertion order.
// The default quiche_linked_hash_map_use_stable_block_list setting selects
// std::list. A node pointer is a stable iterator, including across growth of
// the Go map used as the index. The zero value is ready for insertion.
type QuicheLinkedHashMap[K comparable, V any] struct {
	first, last *linkedHashMapEntry[K, V]
	index       map[K]*linkedHashMapEntry[K, V]
}

type linkedHashMapEntry[K comparable, V any] struct {
	key        K
	value      V
	prev, next *linkedHashMapEntry[K, V]
}

func (it *linkedHashMapEntry[K, V]) Key() K                          { return it.key }
func (it *linkedHashMapEntry[K, V]) Value() V                        { return it.value }
func (it *linkedHashMapEntry[K, V]) Next() *linkedHashMapEntry[K, V] { return it.next }

func newQuicheLinkedHashMap[K comparable, V any](buckets int) QuicheLinkedHashMap[K, V] {
	return QuicheLinkedHashMap[K, V]{index: make(map[K]*linkedHashMapEntry[K, V], buckets)}
}

func (m *QuicheLinkedHashMap[K, V]) Begin() *linkedHashMapEntry[K, V] {
	return m.first
}

func (m *QuicheLinkedHashMap[K, V]) Clear() {
	m.index = nil
	m.first, m.last = nil, nil
}

func (m *QuicheLinkedHashMap[K, V]) Empty() bool {
	return m.first == nil
}

func (m *QuicheLinkedHashMap[K, V]) PopFront() { m.Erase(m.Begin().key) }

func (m *QuicheLinkedHashMap[K, V]) Erase(key K) bool {
	found := m.index[key]
	if found == nil {
		return false
	}
	if found.prev == nil {
		m.first = found.next
	} else {
		found.prev.next = found.next
	}
	if found.next == nil {
		m.last = found.prev
	} else {
		found.next.prev = found.prev
	}
	delete(m.index, key)
	return true
}

func (m *QuicheLinkedHashMap[K, V]) Find(key K) *linkedHashMapEntry[K, V] {
	return m.index[key]
}

func (m *QuicheLinkedHashMap[K, V]) Contains(key K) bool {
	return m.Find(key) != nil
}

func (m *QuicheLinkedHashMap[K, V]) Size() int {
	return len(m.index)
}

// InsertInternal. Inserting an existing key preserves its position and value.
func (m *QuicheLinkedHashMap[K, V]) Insert(key K, value V) (*linkedHashMapEntry[K, V], bool) {
	if existing := m.index[key]; existing != nil {
		return existing, false
	}
	if m.index == nil {
		*m = newQuicheLinkedHashMap[K, V](0)
	}
	entry := &linkedHashMapEntry[K, V]{key: key, value: value, prev: m.last}
	if m.last == nil {
		m.first = entry
	} else {
		m.last.next = entry
	}
	m.last = entry
	m.index[key] = entry
	return entry, true
}
