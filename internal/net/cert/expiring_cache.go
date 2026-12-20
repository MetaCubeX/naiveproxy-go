// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/expiring_cache.h in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"bytes"
	"time"
)

// ExpiringCache specialized for CertVerificationCache.
type verificationCache struct {
	entries map[[32]byte]cacheEntry
}

type cacheEntry struct {
	cachedResult
	cacheValidityPeriod
}

func (c *verificationCache) get(key [32]byte, now time.Time) (cachedResult, bool) {
	entry, ok := c.entries[key]
	if !ok {
		return cachedResult{}, false
	}
	if !entry.valid(now) {
		delete(c.entries, key)
		return cachedResult{}, false
	}
	return entry.cachedResult, true
}

func (c *verificationCache) put(key [32]byte, value cachedResult, now time.Time, expiration cacheValidityPeriod) {
	if _, ok := c.entries[key]; !ok {
		if len(c.entries) == maxCacheEntries {
			c.compact(now)
		}
		if c.entries == nil {
			c.entries = make(map[[32]byte]cacheEntry)
		}
	}
	c.entries[key] = cacheEntry{value, expiration}
}

func (c *verificationCache) compact(now time.Time) {
	for key, entry := range c.entries {
		if !entry.valid(now) {
			delete(c.entries, key)
		}
	}
	if len(c.entries) < maxCacheEntries {
		return
	}

	// ExpiringCache evicts in RequestParams::operator< order.
	for len(c.entries) >= maxCacheEntries {
		var first [32]byte
		found := false
		for key := range c.entries {
			if !found || bytes.Compare(key[:], first[:]) < 0 {
				first, found = key, true
			}
		}
		delete(c.entries, first)
	}
}
