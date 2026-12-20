// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_auth_cache.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"container/list"
	"sort"
	"strings"
	"sync"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func getParentDirectory(path string) string {
	lastSlash := strings.LastIndexByte(path, '/')
	if lastSlash < 0 {
		return path
	}
	return path[:lastSlash+1]
}

func isEnclosingPath(container, path string) bool {
	return container == "" && path == "" || container != "" && strings.HasPrefix(path, container)
}

type authEntry struct {
	schemeHostPort    url.SchemeHostPort
	realm             string
	scheme            AuthScheme
	authChallenge     string
	credentials       base.AuthCredentials
	nonceCount        int32
	paths             list.List // string
	creationTimeTicks time.Time
	lastUseTimeTicks  time.Time
	creationTime      time.Time
}

func (e *authEntry) incrementNonceCount() int32 {
	e.nonceCount++
	return e.nonceCount
}

const (
	maxNumPathsPerRealmEntry = 10
	maxNumRealmEntries       = 20
)

type entryMapKey struct {
	schemeHostPort          url.SchemeHostPort
	target                  AuthTarget
	networkAnonymizationKey base.NetworkAnonymizationKey
}

// A sorted slice implements EntryMap's bounded multimap. Equal keys stay
// together in insertion order, which breaks ties between equal path lengths.
type authCacheRecord struct {
	key   entryMapKey
	entry *authEntry
}

type entryMap []authCacheRecord

type AuthCache struct {
	tickClock                                 func() time.Time
	clock                                     func() time.Time
	keyServerEntriesByNetworkAnonymizationKey bool
	entries                                   entryMap

	// The Go client runs multiple CONNECT jobs concurrently. Hold mu across
	// lookup, nonce increment and identity copy, as on Chromium's sequence.
	mu sync.Mutex
}

func NewAuthCache(keyServerEntriesByNetworkAnonymizationKey bool) *AuthCache {
	return &AuthCache{
		tickClock: chromium.TimeTicksNow,
		clock:     chromium.TimeNow,
		keyServerEntriesByNetworkAnonymizationKey: keyServerEntriesByNetworkAnonymizationKey,
	}
}

// lookup and lookupByPath require the caller to hold mu while using an entry.
func (c *AuthCache) lookup(schemeHostPort url.SchemeHostPort, target AuthTarget, realm string, scheme AuthScheme, networkAnonymizationKey base.NetworkAnonymizationKey) *authEntry {
	i := c.lookupEntryIt(schemeHostPort, target, realm, scheme, networkAnonymizationKey)
	if i == len(c.entries) {
		return nil
	}
	return c.entries[i].entry
}

func (c *AuthCache) lookupByPath(schemeHostPort url.SchemeHostPort, target AuthTarget, networkAnonymizationKey base.NetworkAnonymizationKey, path string) *authEntry {
	parentDir := getParentDirectory(path)
	first, last := c.entries.equalRange(newEntryMapKey(schemeHostPort, target, networkAnonymizationKey, c.keyServerEntriesByNetworkAnonymizationKey))
	bestMatch := len(c.entries)
	bestMatchLength := 0
	for i := first; i != last; i++ {
		length := 0
		entry := c.entries[i].entry
		if entry.hasEnclosingPath(parentDir, &length) && (bestMatch == len(c.entries) || length > bestMatchLength) {
			bestMatch = i
			bestMatchLength = length
		}
	}
	if bestMatch != len(c.entries) {
		bestMatchEntry := c.entries[bestMatch].entry
		bestMatchEntry.lastUseTimeTicks = c.tickClock()
		return bestMatchEntry
	}
	return nil
}

func (c *AuthCache) Add(schemeHostPort url.SchemeHostPort, target AuthTarget, realm string, scheme AuthScheme, networkAnonymizationKey base.NetworkAnonymizationKey, authChallenge string, credentials base.AuthCredentials, path string) *authEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	nowTicks := c.tickClock()
	entry := c.lookup(schemeHostPort, target, realm, scheme, networkAnonymizationKey)
	if entry == nil {
		if len(c.entries) >= maxNumRealmEntries {
			c.evictLeastRecentlyUsedEntry()
		}
		entry = c.entries.insert(newEntryMapKey(schemeHostPort, target, networkAnonymizationKey, c.keyServerEntriesByNetworkAnonymizationKey))
		entry.schemeHostPort = schemeHostPort
		entry.realm = realm
		entry.scheme = scheme
		entry.creationTimeTicks = nowTicks
		entry.creationTime = c.clock()
	}
	entry.authChallenge = authChallenge
	entry.credentials = credentials
	entry.nonceCount = 1
	entry.addPath(path)
	entry.lastUseTimeTicks = nowTicks
	return entry
}

func (e *authEntry) updateStaleChallenge(authChallenge string) {
	e.authChallenge = authChallenge
	e.nonceCount = 1
}

func (e *authEntry) addPath(path string) {
	parentDir := getParentDirectory(path)
	if !e.hasEnclosingPath(parentDir, nil) {
		// std::erase_if(paths_, IsEnclosedBy(parent_dir)).
		for it := e.paths.Front(); it != nil; {
			next := it.Next()
			if isEnclosingPath(parentDir, it.Value.(string)) {
				e.paths.Remove(it)
			}
			it = next
		}
		if e.paths.Len() >= maxNumPathsPerRealmEntry {
			e.paths.Remove(e.paths.Back())
		}
		e.paths.PushFront(parentDir)
	}
}

func (e *authEntry) hasEnclosingPath(dir string, pathLen *int) bool {
	for it := e.paths.Front(); it != nil; it = it.Next() {
		path := it.Value.(string)
		if isEnclosingPath(path, dir) {
			if pathLen != nil {
				*pathLen = len(path)
			}
			if prev := it.Prev(); prev != nil {
				it.Value, prev.Value = prev.Value, it.Value
			}
			return true
		}
	}
	return false
}

func (c *AuthCache) remove(schemeHostPort url.SchemeHostPort, target AuthTarget, realm string, scheme AuthScheme, networkAnonymizationKey base.NetworkAnonymizationKey, credentials base.AuthCredentials) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	i := c.lookupEntryIt(schemeHostPort, target, realm, scheme, networkAnonymizationKey)
	if i == len(c.entries) {
		return false
	}
	entry := c.entries[i].entry
	if credentials.Equals(entry.credentials) {
		c.entries.erase(i)
		return true
	}
	return false
}

func (c *AuthCache) updateStaleChallenge(schemeHostPort url.SchemeHostPort, target AuthTarget, realm string, scheme AuthScheme, networkAnonymizationKey base.NetworkAnonymizationKey, authChallenge string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry := c.lookup(schemeHostPort, target, realm, scheme, networkAnonymizationKey)
	if entry == nil {
		return false
	}
	entry.updateStaleChallenge(authChallenge)
	entry.lastUseTimeTicks = c.tickClock()
	return true
}

func newEntryMapKey(schemeHostPort url.SchemeHostPort, target AuthTarget, networkAnonymizationKey base.NetworkAnonymizationKey, keyServerEntriesByNetworkAnonymizationKey bool) entryMapKey {
	key := entryMapKey{schemeHostPort: schemeHostPort, target: target}
	if target == AuthServer && keyServerEntriesByNetworkAnonymizationKey {
		key.networkAnonymizationKey = networkAnonymizationKey
	}
	return key
}

func (k entryMapKey) less(other entryMapKey) bool {
	if k.schemeHostPort != other.schemeHostPort {
		return k.schemeHostPort.Less(other.schemeHostPort)
	}
	if k.target != other.target {
		return k.target < other.target
	}
	if k.networkAnonymizationKey == other.networkAnonymizationKey {
		return false
	}
	// Only distinct server partitions reach this comparison. The token
	// orders ties, never authorizes a cache hit. A missing token sorts
	// as zero and equalRange still compares the complete keys.
	left, _ := k.networkAnonymizationKey.Token()
	right, _ := other.networkAnonymizationKey.Token()
	return left.Less(right)
}

func (c *AuthCache) lookupEntryIt(schemeHostPort url.SchemeHostPort, target AuthTarget, realm string, scheme AuthScheme, networkAnonymizationKey base.NetworkAnonymizationKey) int {
	first, last := c.entries.equalRange(newEntryMapKey(schemeHostPort, target, networkAnonymizationKey, c.keyServerEntriesByNetworkAnonymizationKey))
	for i := first; i != last; i++ {
		entry := c.entries[i].entry
		if entry.scheme == scheme && entry.realm == realm {
			entry.lastUseTimeTicks = c.tickClock()
			return i
		}
	}
	return len(c.entries)
}

func (c *AuthCache) evictLeastRecentlyUsedEntry() {
	nowTicks := c.tickClock()
	oldest := len(c.entries)
	oldestLastUseTimeTicks := nowTicks
	for i, it := range c.entries {
		if it.entry.lastUseTimeTicks.Before(oldestLastUseTimeTicks) || oldest == len(c.entries) {
			oldest = i
			oldestLastUseTimeTicks = it.entry.lastUseTimeTicks
		}
	}
	c.entries.erase(oldest)
}

// The equivalent of std::multimap operations for at most 20 entries.
// Compare complete keys for equality so distinct server partitions remain
// separate even when they have the same origin and target.
func (m entryMap) equalRange(key entryMapKey) (int, int) {
	first := sort.Search(len(m), func(i int) bool { return !m[i].key.less(key) })
	for first < len(m) && m[first].key != key && !key.less(m[first].key) {
		first++
	}
	last := first
	for last < len(m) && m[last].key == key {
		last++
	}
	return first, last
}

func (m *entryMap) insert(key entryMapKey) *authEntry {
	_, pos := m.equalRange(key)
	entry := new(authEntry)
	*m = append(*m, authCacheRecord{})
	copy((*m)[pos+1:], (*m)[pos:])
	(*m)[pos] = authCacheRecord{key, entry}
	return entry
}

func (m *entryMap) erase(pos int) {
	copy((*m)[pos:], (*m)[pos+1:])
	(*m)[len(*m)-1] = authCacheRecord{}
	*m = (*m)[:len(*m)-1]
}
