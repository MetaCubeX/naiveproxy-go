// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_session_pool.cc in NaiveProxy v154.0.8037.49-5.

package http3

import (
	"context"
	"net"
	"sort"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/net/quic"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func hostsFromSchemeHostPorts(schemeHostPorts []url.SchemeHostPort) map[string]struct{} {
	hosts := make(map[string]struct{})
	for _, schemeHostPort := range schemeHostPorts {
		hosts[schemeHostPort.Host] = struct{}{}
	}
	return hosts
}

// A request owns a session handle from SetSession until ReleaseSessionHandle.
type SessionRequest struct {
	pool              *SessionPool
	sessionKey        quic.SessionKey
	callback          func(error)
	session           *SessionHandle
	wasAddedToJob     bool
	wasRemovedFromJob bool
}

func NewSessionRequest(pool *SessionPool) *SessionRequest {
	return &SessionRequest{pool: pool}
}

func (r *SessionRequest) addedToJob() {
	chromium.Check(!r.wasAddedToJob, "QUIC request already added to a job")
	r.wasAddedToJob = true
}

func (r *SessionRequest) removedFromJob() {
	chromium.Check(r.wasAddedToJob, "QUIC request was never added to a job")
	chromium.Check(!r.wasRemovedFromJob, "QUIC request was already removed from a job")
	r.wasRemovedFromJob = true
}

// QuicSessionRequest::~QuicSessionRequest.
func (r *SessionRequest) reset() {
	if r.pool != nil && r.callback != nil {
		r.pool.cancelRequest(r)
	}
	r.pool = nil
	r.callback = nil
	r.session = nil
}

func (r *SessionRequest) Request(ctx context.Context, destination url.SchemeHostPort, proxyChain base.ProxyChain, key base.NetworkAnonymizationKey, requestURL url.GURL, callback func(error)) error {
	r.sessionKey = quic.NewSessionKey(base.HostPortPairFromURL(requestURL), proxyChain, key)
	rv := r.pool.requestSession(ctx, r.sessionKey, destination, r)
	if rv == base.ERR_IO_PENDING {
		r.callback = callback
	} else {
		r.pool = nil
	}
	return rv
}

func (r *SessionRequest) onRequestComplete(rv error) {
	r.pool = nil
	if callback := r.callback; callback != nil {
		r.callback = nil
		callback(rv)
	}
}

func (r *SessionRequest) ReleaseSessionHandle() *SessionHandle {
	if r.session == nil || !r.session.IsConnected() {
		return nil
	}
	session := r.session
	r.session = nil
	return session
}

func (r *SessionRequest) setSession(session *SessionHandle) {
	r.session = session
}

// SessionPool owns every connection from CreateSessionHelper until the
// session reports OnSessionClosed. Only activated sessions have an alias.
type SessionPool struct {
	*core.QuicSessionPool
	network              socket.Network
	sslClientContext     *ssl.ClientContext
	originsToForceQUICOn []url.SchemeHostPort

	closed                bool
	allSessions           map[*Session]struct{}
	activeSessions        map[quic.SessionKey]*Session
	activeCryptoConfigMap map[quicCryptoClientConfigKey]*quicCryptoClientConfigOwner
	recentCryptoConfigMap *chromium.LRUCache[quicCryptoClientConfigKey, *quicCryptoClientConfigOwner]
	activeJobs            map[quic.SessionKey]*directJob
	clockSkewDetector     quicClockSkewDetector
}

func NewSessionPool(runner *chromium.SingleThreadTaskRunner, network socket.Network, client *ssl.ClientContext, properties *serverproperties.ServerProperties, originsToForceQUICOn map[url.SchemeHostPort]struct{}) *SessionPool {
	s := &SessionPool{
		QuicSessionPool:  core.NewQuicSessionPool(properties),
		network:          network,
		sslClientContext: client,
	}
	s.Runner = runner
	// QuicSessionPool copies QuicParams before creating any crypto configs.
	origins := make([]url.SchemeHostPort, 0, len(originsToForceQUICOn))
	for origin := range originsToForceQUICOn {
		origins = append(origins, origin)
	}
	if len(origins) > 1 {
		sort.Slice(origins, func(i, j int) bool { return origins[i].Less(origins[j]) })
	}
	s.originsToForceQUICOn = origins
	s.allSessions = make(map[*Session]struct{})
	s.activeSessions = make(map[quic.SessionKey]*Session)
	s.activeCryptoConfigMap = make(map[quicCryptoClientConfigKey]*quicCryptoClientConfigOwner)
	s.recentCryptoConfigMap = chromium.NewLRUCache[quicCryptoClientConfigKey, *quicCryptoClientConfigOwner](maxRecentCryptoConfigs)
	s.activeJobs = make(map[quic.SessionKey]*directJob)
	s.clockSkewDetector = quicClockSkewDetector{lastTicksTime: chromium.TimeTicksNow(), lastWallTime: chromium.TimeNow()}
	return s
}

// Each session has one alias. The outbound never pools by IP or DNS name.
func (s *SessionPool) findExistingSession(key quic.SessionKey) *Session {
	return s.activeSessions[key]
}

func (s *SessionPool) hasActiveSession(key quic.SessionKey) bool {
	return s.activeSessions[key] != nil
}

func (s *SessionPool) requestSession(ctx context.Context, sessionKey quic.SessionKey, destination url.SchemeHostPort, request *SessionRequest) error {
	if s.closed {
		return net.ErrClosed
	}

	if s.clockSkewDetector.clockSkewDetected(chromium.TimeTicksNow(), chromium.TimeNow()) {
		s.markAllActiveSessionsGoingAway()
	}
	if existingSession := s.findExistingSession(sessionKey); existingSession != nil {
		handle := existingSession.createHandle()
		if handle.IsConnected() {
			request.setSession(handle)
			return nil
		}
		// The transport may be going away before OnSessionClosed runs.
		s.onSessionGoingAway(existingSession)
	}
	if activeJob := s.activeJobs[sessionKey]; activeJob != nil {
		activeJob.addRequest(request)
		return base.ERR_IO_PENDING
	}

	key := quic.SessionAliasKey{Destination: destination, SessionKey: sessionKey}
	if !sessionKey.ProxyChain.IsDirect() {
		return base.ERR_UNEXPECTED
	}
	job := newDirectJob(s, key, s.createCryptoConfigHandle(newQuicCryptoClientConfigKey(sessionKey)))
	rv := job.run(ctx, func(rv error) {
		defer close(job.done)
		defer job.cancel()
		s.onJobComplete(job, rv)
	})
	if rv == base.ERR_IO_PENDING {
		job.addRequest(request)
		s.activeJobs[sessionKey] = job
		return rv
	}
	defer job.cryptoConfigHandle.release()
	if rv == nil {
		session := s.activeSessions[sessionKey]
		if session == nil {
			return base.ERR_QUIC_PROTOCOL_ERROR
		}
		request.setSession(session.createHandle())
	}
	return rv
}

// Removing the sole alias does not invalidate existing stream handles.
func (s *SessionPool) onSessionGoingAway(session *Session) {
	key := session.sessionAliasKey.SessionKey
	if s.activeSessions[key] == session {
		delete(s.activeSessions, key)
		session.conn.OnSessionGoingAway()
	}
}

func (s *SessionPool) onSessionClosed(session *Session) {
	s.onSessionGoingAway(session)
	_, ok := s.allSessions[session]
	chromium.Check(ok, "unknown QUIC session")
	session.cryptoConfigHandle.release()
	delete(s.allSessions, session)
}

// Removing the last request does not cancel the shared handshake.
func (s *SessionPool) cancelRequest(request *SessionRequest) {
	if job := s.activeJobs[request.sessionKey]; job != nil {
		// A completion callback may already have started a new job for this key.
		if _, attached := job.requests[request]; attached {
			job.removeRequest(request)
		}
	}
}

// Close mirrors ~QuicSessionPool. Stop attempts before releasing sessions
// they may still be initializing. Only pool destruction clears cached configs.
func (s *SessionPool) Close() {
	s.cancelAndWaitForJobs()
	s.closeAllSessionsAndWait(base.ERR_ABORTED, core.QUICConnectionCancelled)
	s.Runner.Call(s.recentCryptoConfigMap.Clear)
}

// Close active sessions first, then the rest. Closing a session removes
// its alias inline but leaves it in allSessions until transport cleanup.
func (s *SessionPool) closeAllSessions(netError error, quicError uint32) []*Session {
	current := make([]*Session, 0, len(s.allSessions))
	for _, session := range s.activeSessions {
		current = append(current, session)
	}
	for session := range s.allSessions {
		if s.activeSessions[session.sessionAliasKey.SessionKey] != session {
			current = append(current, session)
		}
	}
	for _, session := range current {
		session.closeSessionOnError(netError, quicError)
	}
	return current
}

func (s *SessionPool) onJobComplete(job *directJob, rv error) {
	key := job.key.SessionKey
	chromium.Check(s.activeJobs[key] == job, "unknown QUIC session job")
	// Remove the job before calling any request, but keep its crypto
	// configuration alive until the last callback returns.
	delete(s.activeJobs, key)
	defer job.cryptoConfigHandle.release()

	// GOAWAY or transport shutdown can arrive between DoConfirmConnection
	// and the completion callback on the owning network sequence.
	if s.closed {
		rv = net.ErrClosed
	} else if rv == nil && s.activeSessions[key] == nil {
		rv = base.ERR_CONNECTION_CLOSED
	}
	if rv == nil {
		if !s.HasQuicEverWorkedOnCurrentNetwork() {
			s.SetHasQuicEverWorkedOnCurrentNetwork(true)
		}
		session := s.activeSessions[key]
		// Set every handle before a callback can start a new request.
		for request := range job.requests {
			request.setSession(session.createHandle())
		}
	}
	// Callbacks may request another session or cancel a sibling inline.
	// All handles are visible and the completed job is no longer reusable.
	for request := range job.requests {
		request.onRequestComplete(rv)
	}
}

func (s *SessionPool) createSessionAsync(ctx context.Context, callback func(*Session, error), key quic.SessionAliasKey, requireConfirmation bool, endpoint socket.ServiceEndpoint) error {
	connectAndConfigureCallback := func(udp net.Conn, rv error) {
		s.finishCreateSession(callback, key, requireConfirmation, endpoint, udp, rv)
	}
	s.connectAndConfigureSocket(ctx, connectAndConfigureCallback, endpoint.AddrPort)
	return base.ERR_IO_PENDING
}

func (s *SessionPool) finishCreateSession(callback func(*Session, error), key quic.SessionAliasKey, requireConfirmation bool, endpoint socket.ServiceEndpoint, udp net.Conn, rv error) {
	if rv != nil {
		callback(nil, rv)
		return
	}
	session, rv := s.createSessionHelper(key, requireConfirmation, endpoint, udp)
	callback(session, rv)
}

// CreateSessionHelper takes ownership of a connected datagram socket.
// The direct job and the connection each own a crypto configuration handle.
func (s *SessionPool) createSessionHelper(key quic.SessionAliasKey, requireConfirmation bool, endpoint socket.ServiceEndpoint, udp net.Conn) (*Session, error) {
	if s.closed {
		if udp != nil {
			base.CloseHost(s.Runner, udp, nil)
		}
		return nil, net.ErrClosed
	}
	handle := s.createCryptoConfigHandle(newQuicCryptoClientConfigKey(key.SessionKey))

	serverID := key.SessionKey.ServerID
	cryptoConfig := handle.getConfig().ForEndpoint(serverID.Host, int(serverID.Port), endpoint.ECHConfigList)
	conn, err := s.NewClientSession(udp, key.SessionKey, requireConfirmation, cryptoConfig)
	if err != nil {
		handle.release()
		return nil, err
	}
	session := newClientSession(conn, s, key, handle)
	s.allSessions[session] = struct{}{}

	if err := session.initialize(); err != nil || conn.Err() != nil {
		conn.RequestClose(core.QUICConnectionCancelled, "initialization failed")
		session.h3.Close()
		s.onSessionClosed(session)
		return nil, base.ERR_CONNECTION_CLOSED
	}
	// A port probe may change the local port, never the resolved peer.
	peerAddress := endpoint.AddrPort
	conn.SetPortMigrationDialer(peerAddress, func(ctx context.Context) (net.Conn, error) {
		return s.configureSocket(ctx, peerAddress)
	})
	conn.SetOnClosed(session.onConnectionClosed)
	return session, nil
}

func (s *SessionPool) activateSession(key quic.SessionAliasKey, session *Session) error {
	if s.closed {
		return net.ErrClosed
	}
	if session.err != nil || session.h3.GoAwayReceived {
		return base.ERR_CONNECTION_CLOSED
	}
	chromium.Check(s.activeSessions[key.SessionKey] == nil, "duplicate QUIC session")
	if err := session.conn.Activate(); err != nil {
		return err
	}
	s.activateAndMapSessionToAliasKey(session, key)
	return nil
}

// A clock change affects every key in this pool.
func (s *SessionPool) markAllActiveSessionsGoingAway() {
	for _, session := range s.activeSessions {
		s.onSessionGoingAway(session)
	}
}

func (s *SessionPool) activateAndMapSessionToAliasKey(session *Session, key quic.SessionAliasKey) {
	s.activeSessions[key.SessionKey] = session
}
