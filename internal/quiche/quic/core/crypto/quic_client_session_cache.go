// Copyright (c) 2021 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/crypto/quic_client_session_cache.cc in NaiveProxy v154.0.8037.49-5.

package crypto

import (
	"bytes"
	"sync"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
)

const defaultMaxEntries = 1024

func isValid(session *ssl.Session, now uint64) bool {
	if session == nil {
		return false
	}
	// QUICHE and BoringSSL may sample the wall clock on different sides of a second.
	created := uint64(session.Time())
	return !(now+1 < created || now >= created+uint64(session.Timeout()))
}

func doApplicationStatesMatch(state, other []byte) bool {
	if (state != nil && other == nil) || (state == nil && other != nil) {
		return false
	}
	if (state == nil && other == nil) || bytes.Equal(state, other) {
		return true
	}
	return false
}

type cacheEntry struct {
	key                     string // first member of the LRU key-value pair
	sessions                [2]*ssl.Session
	params                  TransportParameters
	applicationState, token []byte
}

// ClientSessionCache retains the two most recent tickets when both the
// transport parameters and the application state match. Multiple QUIC
// connections of the same outbound can access it concurrently.
type ClientSessionCache struct {
	cache quicLRUCache
	mu    sync.Mutex
}

func (c *ClientSessionCache) Insert(serverID ServerID, session *ssl.Session, params TransportParameters, applicationState []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	iter := c.cache.lookup(serverID.cacheKey)
	if iter == nil {
		c.createAndInsertEntry(serverID, session, params, applicationState)
		return
	}
	entry := iter.Value.(*cacheEntry)
	if params.Equal(entry.params) && doApplicationStatesMatch(applicationState, entry.applicationState) {
		entry.pushSession(session)
		return
	}
	c.cache.erase(iter)
	c.createAndInsertEntry(serverID, session, params, applicationState)
}

func (c *ClientSessionCache) Lookup(serverID ServerID, now uint64) *ResumptionState {
	c.mu.Lock()
	defer c.mu.Unlock()
	iter := c.cache.lookup(serverID.cacheKey)
	if iter == nil {
		return nil
	}
	entry := iter.Value.(*cacheEntry)
	if !isValid(entry.peekSession(), now) {
		c.cache.erase(iter)
		return nil
	}
	state := new(ResumptionState)
	state.TLSSession = entry.popSession()
	if entry.params != nil {
		state.TransportParams = entry.params.Clone()
	}
	if entry.applicationState != nil {
		state.ApplicationState = bytes.Clone(entry.applicationState)
	}
	if len(entry.token) > 0 {
		state.Token = entry.token
		entry.token = nil
	}
	return state
}

func (c *ClientSessionCache) ClearEarlyData(serverID ServerID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	iter := c.cache.lookup(serverID.cacheKey)
	if iter == nil {
		return
	}
	entry := iter.Value.(*cacheEntry)
	for i, session := range entry.sessions {
		if session != nil {
			entry.sessions[i] = session.CopyWithoutEarlyData()
		}
	}
}

func (c *ClientSessionCache) OnNewTokenReceived(serverID ServerID, token []byte) {
	if len(token) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	iter := c.cache.lookup(serverID.cacheKey)
	if iter == nil {
		return
	}
	iter.Value.(*cacheEntry).token = bytes.Clone(token)
}

func (c *ClientSessionCache) createAndInsertEntry(serverID ServerID, session *ssl.Session, params TransportParameters, applicationState []byte) {
	entry := new(cacheEntry)
	entry.pushSession(session)
	entry.params = params.Clone()
	if applicationState != nil {
		entry.applicationState = bytes.Clone(applicationState)
	}
	c.cache.insert(serverID.cacheKey, entry)
}

func (e *cacheEntry) pushSession(session *ssl.Session) {
	if e.sessions[0] != nil {
		e.sessions[1] = e.sessions[0]
	}
	e.sessions[0] = session
}

func (e *cacheEntry) popSession() *ssl.Session {
	if e.sessions[0] == nil {
		return nil
	}
	session := e.sessions[0]
	e.sessions[0] = e.sessions[1]
	e.sessions[1] = nil
	return session
}

func (e *cacheEntry) peekSession() *ssl.Session {
	return e.sessions[0]
}
