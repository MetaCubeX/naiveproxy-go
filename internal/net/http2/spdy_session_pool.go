// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_session_pool.cc in NaiveProxy v154.0.8037.49-5.

package http2

import (
	"sync"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

// SessionPool owns both available and draining sessions. This proxy does
// not pool by IP or create aliases for WebSockets. HttpNetworkSession
// serializes the final lookup and insertion. A read or write callback may
// unmap a session at any time, so never take a session lock under mu.
type SessionPool struct {
	runner               *chromium.SingleThreadTaskRunner
	httpServerProperties *serverproperties.ServerProperties
	mu                   sync.Mutex
	sessions             map[*Session]struct{}
	availableSessions    map[SessionKey]*Session
	initialSettings      wire.SettingsMap // Read-only after construction.
}

func NewSessionPool(runner *chromium.SingleThreadTaskRunner, properties *serverproperties.ServerProperties) *SessionPool {
	settings := wire.SettingsMap{decoder.InitialWindowSize: uint32(streamMaxRecvWindowSize)}
	return &SessionPool{
		runner:               runner,
		httpServerProperties: properties,
		sessions:             make(map[*Session]struct{}),
		availableSessions:    make(map[SessionKey]*Session),
		initialSettings:      addDefaultHTTP2Settings(settings),
	}
}

func (p *SessionPool) CreateAvailableSessionFromSocket(key SessionKey, conn ssl.ClientSocket) (spdy.Session, error) {
	if conn == nil {
		return nil, base.ERR_INVALID_ARGUMENT
	}
	session := p.createSession(key)
	session.mu.Lock()
	defer session.mu.Unlock()
	session.initializeWithSocket(conn, p)
	return p.insertSession(key, session)
}

func (p *SessionPool) FindAvailableSession(key SessionKey) spdy.Session {
	p.mu.Lock()
	defer p.mu.Unlock()
	session := p.lookupAvailableSessionByKey(key)
	if session == nil {
		return nil
	}
	if key == session.spdySessionKey {
		return session
	}
	return nil
}

func (p *SessionPool) makeSessionUnavailable(session *Session) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.unmapKey(session.spdySessionKey, session)
}

func (p *SessionPool) removeUnavailableSession(session *Session) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.sessions, session)
}

func (p *SessionPool) CloseCurrentIdleSessions() {
	p.closeCurrentSessionsHelper(base.ERR_ABORTED, "Closing idle sessions.", true)
}

// The owner stops new jobs before shutdown. A single snapshot therefore
// covers all sessions. TaskRunner.Close joins their host cleanup.
func (p *SessionPool) CloseAllSessions() {
	currentSessions := p.closeCurrentSessionsHelper(base.ERR_ABORTED, "Closing all sessions.", false)
	for _, session := range currentSessions {
		session.mu.Lock()
		session.closeTransport()
		session.mu.Unlock()
	}
}

func (p *SessionPool) mapKeyToAvailableSession(key SessionKey, session *Session) {
	if p.availableSessions[key] != nil {
		panic("duplicate SPDY session")
	}
	p.availableSessions[key] = session
}

func (p *SessionPool) lookupAvailableSessionByKey(key SessionKey) *Session {
	return p.availableSessions[key]
}

func (p *SessionPool) unmapKey(key SessionKey, expected *Session) {
	session := p.lookupAvailableSessionByKey(key)
	// A late release must not remove a replacement with the same key.
	if session != expected {
		return
	}
	delete(p.availableSessions, key)
}

func (p *SessionPool) getCurrentSessions() []*Session {
	p.mu.Lock()
	defer p.mu.Unlock()
	currentSessions := make([]*Session, 0, len(p.sessions))
	for session := range p.sessions {
		currentSessions = append(currentSessions, session)
	}
	return currentSessions
}

func (p *SessionPool) closeCurrentSessionsHelper(err base.NetError, description string, idleOnly bool) []*Session {
	currentSessions := p.getCurrentSessions()
	for _, session := range currentSessions {
		session.mu.Lock()
		if idleOnly && session.isActive() {
			session.mu.Unlock()
			continue
		}
		if session.availabilityState == draining {
			session.mu.Unlock()
			continue
		}
		session.closeSessionOnError(err, description)
		session.mu.Unlock()
	}
	return currentSessions
}

func (p *SessionPool) createSession(key SessionKey) *Session {
	session := newSession(key, p.httpServerProperties, p.initialSettings)
	session.runner = p.runner
	return session
}

func (p *SessionPool) insertSession(key SessionKey, session *Session) (spdy.Session, error) {
	p.mu.Lock()
	p.sessions[session] = struct{}{}
	p.mapKeyToAvailableSession(key, session)
	p.mu.Unlock()

	// kSpdySessionForProxyAdditionalChecks is enabled.
	if !session.hasAcceptableTransportSecurity() {
		session.closeSessionOnError(base.ERR_HTTP2_INADEQUATE_TRANSPORT_SECURITY, "")
		return nil, base.ERR_HTTP2_INADEQUATE_TRANSPORT_SECURITY
	}
	if rv := session.parseAlps(); rv != nil {
		return nil, rv
	}
	return session, nil
}
