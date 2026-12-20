// Copyright (c) 2018 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_lru_cache.h in NaiveProxy v154.0.8037.49-5.

package crypto

import "container/list"

// QuicLRUCache specialized for the client ticket cache. Its owner holds
// the mutex through the last use of any element returned by lookup.
type quicLRUCache struct {
	order   list.List
	entries map[string]*list.Element
}

func (c *quicLRUCache) insert(key string, value *cacheEntry) {
	if it := c.entries[key]; it != nil {
		c.erase(it)
	}
	if c.entries == nil {
		c.entries = make(map[string]*list.Element)
	}
	value.key = key
	c.entries[key] = c.order.PushBack(value)
	if len(c.entries) > defaultMaxEntries {
		c.erase(c.order.Front())
	}
}

func (c *quicLRUCache) lookup(key string) *list.Element {
	iter := c.entries[key]
	if iter == nil {
		return iter
	}
	// QuicheLinkedHashMap erases then re-inserts the same value at the back.
	c.order.MoveToBack(iter)
	return iter
}

func (c *quicLRUCache) erase(iter *list.Element) {
	delete(c.entries, iter.Value.(*cacheEntry).key)
	c.order.Remove(iter)
}
