// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_session_pool.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
)

// spdySessionPool and its sessions run on the same network sequence.
// A session can be unavailable for new streams while existing ones drain.
type spdySessionPool struct {
	runner                   *chromium.SingleThreadTaskRunner
	httpServerProperties     *serverproperties.ServerProperties
	sessions                 map[*spdySession]struct{}
	availableSessions        map[SpdySessionKey]*spdySession
	sessionMaxRecvWindowSize int
	initialSettings          wire.SettingsMap // Read-only after construction.
}

func newSpdySessionPool(runner *chromium.SingleThreadTaskRunner, properties *serverproperties.ServerProperties,
	sessionMaxRecvWindowSize int, initialSettings wire.SettingsMap) *spdySessionPool {
	return &spdySessionPool{
		runner:                   runner,
		httpServerProperties:     properties,
		sessions:                 make(map[*spdySession]struct{}),
		availableSessions:        make(map[SpdySessionKey]*spdySession),
		sessionMaxRecvWindowSize: sessionMaxRecvWindowSize,
		initialSettings:          initialSettings,
	}
}

// Close mirrors ~SpdySessionPool. The runner is about to stop, so the
// remaining sockets cannot wait for another write completion.
func (p *spdySessionPool) Close() {
	p.CloseAllSessions()
	for session := range p.sessions {
		p.removeUnavailableSession(session)
	}
}

func (p *spdySessionPool) CreateAvailableSessionFromSocket(key SpdySessionKey, conn ssl.ClientSocket) (spdy.Session, error) {
	if conn == nil {
		return nil, base.ERR_INVALID_ARGUMENT
	}
	session := p.createSession(key)
	session.initializeWithSocket(conn, p)
	return p.insertSession(key, session)
}

func (p *spdySessionPool) FindAvailableSession(key SpdySessionKey) spdy.Session {
	session := p.lookupAvailableSessionByKey(key)
	if session == nil {
		return nil
	}
	if key == session.spdySessionKey {
		return session
	}
	return nil
}

func (p *spdySessionPool) makeSessionUnavailable(session *spdySession) {
	p.unmapKey(session.spdySessionKey, session)
}

func (p *spdySessionPool) removeUnavailableSession(session *spdySession) {
	delete(p.sessions, session)
	session.destroy()
}

func (p *spdySessionPool) CloseCurrentIdleSessions() {
	p.closeCurrentSessionsHelper(base.ERR_ABORTED, "Closing idle sessions.", true)
}

func (p *spdySessionPool) CloseAllSessions() {
	// Closing a stream can synchronously create a session for another job.
	// Take a fresh snapshot until every remaining session is draining.
drain:
	for {
		for session := range p.sessions {
			if session.availabilityState != draining {
				p.closeCurrentSessionsHelper(base.ERR_ABORTED, "Closing all sessions.", false)
				continue drain
			}
		}
		return
	}
}

func (p *spdySessionPool) mapKeyToAvailableSession(key SpdySessionKey, session *spdySession) {
	chromium.Check(p.availableSessions[key] == nil, "duplicate SPDY session")
	p.availableSessions[key] = session
}

func (p *spdySessionPool) lookupAvailableSessionByKey(key SpdySessionKey) *spdySession {
	return p.availableSessions[key]
}

func (p *spdySessionPool) unmapKey(key SpdySessionKey, expected *spdySession) {
	session := p.lookupAvailableSessionByKey(key)
	// A late release must not remove a replacement with the same key.
	if session != expected {
		return
	}
	delete(p.availableSessions, key)
}

func (p *spdySessionPool) getCurrentSessions() []*spdySession {
	currentSessions := make([]*spdySession, 0, len(p.sessions))
	for session := range p.sessions {
		currentSessions = append(currentSessions, session)
	}
	return currentSessions
}

func (p *spdySessionPool) closeCurrentSessionsHelper(err base.NetError, description string, idleOnly bool) {
	currentSessions := p.getCurrentSessions()
	for _, session := range currentSessions {
		if idleOnly && session.isActive() {
			continue
		}
		if session.availabilityState == draining {
			continue
		}
		session.closeSessionOnError(err, description)
	}
}

func (p *spdySessionPool) createSession(key SpdySessionKey) *spdySession {
	session := newSpdySession(key, p.httpServerProperties, p.sessionMaxRecvWindowSize, p.initialSettings)
	session.runner = p.runner
	return session
}

func (p *spdySessionPool) insertSession(key SpdySessionKey, session *spdySession) (spdy.Session, error) {
	p.sessions[session] = struct{}{}
	p.mapKeyToAvailableSession(key, session)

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
