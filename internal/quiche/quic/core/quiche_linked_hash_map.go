// Copyright (c) 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/common/quiche_linked_hash_map.h in NaiveProxy v154.0.8037.49-5.

package core

// The default quiche_linked_hash_map_use_stable_block_list setting selects
// std::list. A node pointer is a stable iterator, including across growth of
// the Go map used as the index. The zero value is ready for insertion.
type quicheLinkedHashMap[K comparable, V any] struct {
	first, last *linkedHashMapEntry[K, V]
	index       map[K]*linkedHashMapEntry[K, V]
}

type linkedHashMapEntry[K comparable, V any] struct {
	key        K
	value      V
	prev, next *linkedHashMapEntry[K, V]
}

func (m *quicheLinkedHashMap[K, V]) begin() *linkedHashMapEntry[K, V] {
	return m.first
}

func (m *quicheLinkedHashMap[K, V]) empty() bool {
	return m.first == nil
}

func (m *quicheLinkedHashMap[K, V]) popFront() { m.erase(m.begin().key) }

func (m *quicheLinkedHashMap[K, V]) erase(key K) bool {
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

func (m *quicheLinkedHashMap[K, V]) find(key K) *linkedHashMapEntry[K, V] {
	return m.index[key]
}

func (m *quicheLinkedHashMap[K, V]) contains(key K) bool {
	return m.find(key) != nil
}

func (m *quicheLinkedHashMap[K, V]) size() int {
	return len(m.index)
}

// InsertInternal. Inserting an existing key preserves its position and value.
func (m *quicheLinkedHashMap[K, V]) insert(key K, value V) (*linkedHashMapEntry[K, V], bool) {
	if existing := m.index[key]; existing != nil {
		return existing, false
	}
	if m.index == nil {
		m.index = make(map[K]*linkedHashMapEntry[K, V])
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
