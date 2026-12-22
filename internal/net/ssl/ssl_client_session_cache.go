// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/ssl/ssl_client_session_cache.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"github.com/metacubex/naiveproxy-go/internal/base"
	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
)

const (
	maxEntries           = 1024
	expirationCheckCount = 256
)

// SSLClientSessionCache::Key. Privacy mode, proxy chain, chain index
// and session usage are constant within a single outbound.
type sessionKey struct {
	server                  netbase.HostPortPair
	destIP                  string
	networkAnonymizationKey netbase.NetworkAnonymizationKey
}

type sessionEntry struct {
	sessions [2]*bssl.Session
}

// ClientSessionCache stores TLS sessions for the sockets on one network sequence.
type ClientSessionCache struct {
	generationNumber  uint64
	cache             *base.LRUCache[sessionKey, sessionEntry]
	lookupsSinceFlush int
}

func NewClientSessionCache() *ClientSessionCache {
	return &ClientSessionCache{cache: base.NewLRUCache[sessionKey, sessionEntry](maxEntries)}
}

func (c *ClientSessionCache) lookup(key sessionKey) *bssl.Session {
	c.lookupsSinceFlush++
	if c.lookupsSinceFlush >= expirationCheckCount {
		c.lookupsSinceFlush = 0
		c.flushExpiredSessions()
	}
	iter := c.cache.Get(key)
	if iter == nil {
		return nil
	}
	now := base.TimeNow().Unix()
	s := iter.Value.pop()
	if iter.Value.expireSessions(now) {
		c.cache.Erase(iter)
	}
	if isExpired(s, now) {
		s = nil
	}
	return s
}

func (c *ClientSessionCache) insert(generationNumber uint64, key sessionKey, s *bssl.Session) {
	if generationNumber != c.generationNumber {
		return
	}
	iter := c.cache.Get(key)
	if iter == nil {
		iter = c.cache.Put(key, sessionEntry{})
	}
	if iter == nil {
		return
	}
	iter.Value.push(s)
}

func (c *ClientSessionCache) flush() {
	c.generationNumber++
	c.cache.Clear()
}

func isExpired(s *bssl.Session, now int64) bool {
	if s == nil || now < 0 {
		return true
	}
	nowU64 := uint64(now)
	created := s.Time()
	return nowU64 < created-1 || nowU64 >= created+uint64(s.Timeout())
}

func (e *sessionEntry) push(s *bssl.Session) {
	if e.sessions[0] != nil && e.sessions[0].ShouldBeSingleUse() {
		e.sessions[1] = e.sessions[0]
	}
	e.sessions[0] = s
}

func (e *sessionEntry) pop() *bssl.Session {
	if e.sessions[0] == nil {
		return nil
	}
	s := e.sessions[0]
	if s.ShouldBeSingleUse() {
		e.sessions[0], e.sessions[1] = e.sessions[1], nil
	}
	return s
}

func (e *sessionEntry) expireSessions(now int64) bool {
	if e.sessions[0] == nil {
		return true
	}
	if isExpired(e.sessions[0], now) {
		return true
	}
	if e.sessions[1] != nil && isExpired(e.sessions[1], now) {
		e.sessions[1] = nil
	}
	return false
}

func (c *ClientSessionCache) flushExpiredSessions() {
	now := base.TimeNow().Unix()
	for iter := c.cache.Begin(); iter != nil; {
		if iter.Value.expireSessions(now) {
			iter = c.cache.Erase(iter)
		} else {
			iter = iter.Next()
		}
	}
}
