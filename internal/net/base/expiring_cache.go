// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/expiring_cache.h in NaiveProxy v154.0.8037.49-5.

package base

type cacheKey[K any] interface {
	comparable
	Less(K) bool
}

type cacheEntry[V, E any] struct {
	value      V
	expiration E
}

// ExpiringCache checks freshness on lookup and when a new key would
// overflow the cache. The client uses the default no-op eviction handler.
type ExpiringCache[K cacheKey[K], V, E any] struct {
	maxEntries     int
	entries        map[K]*cacheEntry[V, E]
	expirationComp func(now, expiration E) bool
}

func NewExpiringCache[K cacheKey[K], V, E any](maxEntries int, expirationComp func(E, E) bool) ExpiringCache[K, V, E] {
	return ExpiringCache[K, V, E]{maxEntries: maxEntries, expirationComp: expirationComp}
}

func (c *ExpiringCache[K, V, E]) Get(key K, now E) *V {
	entry := c.entries[key]
	if entry == nil {
		return nil
	}
	if !c.expirationComp(now, entry.expiration) {
		c.evict(key)
		return nil
	}
	return &entry.value
}

func (c *ExpiringCache[K, V, E]) Put(key K, value V, now, expiration E) {
	entry := c.entries[key]
	if entry == nil {
		if len(c.entries) == c.maxEntries {
			c.compact(now)
		}
		if c.entries == nil {
			c.entries = make(map[K]*cacheEntry[V, E])
		}
		c.entries[key] = &cacheEntry[V, E]{value, expiration}
	} else {
		entry.value = value
		entry.expiration = expiration
	}
}

func (c *ExpiringCache[K, V, E]) Size() int { return len(c.entries) }

func (c *ExpiringCache[K, V, E]) compact(now E) {
	for key, entry := range c.entries {
		if !c.expirationComp(now, entry.expiration) {
			c.evict(key)
		}
	}
	if len(c.entries) < c.maxEntries {
		return
	}
	for len(c.entries) != 0 && len(c.entries) >= c.maxEntries {
		c.evict(c.firstKey())
	}
}

func (c *ExpiringCache[K, V, E]) evict(key K) {
	delete(c.entries, key)
}

// EntryMap is a std::map. Only capacity eviction observes its key order.
func (c *ExpiringCache[K, V, E]) firstKey() K {
	var first K
	found := false
	for key := range c.entries {
		if !found || key.Less(first) {
			first, found = key, true
		}
	}
	return first
}
