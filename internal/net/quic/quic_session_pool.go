// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_session_pool.cc in NaiveProxy v154.0.8037.49-5.

package quic

import (
	"context"
	"net"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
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
	sessionKey        core.SessionKey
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

// Close cancels a pending request as in QuicSessionRequest::~QuicSessionRequest.
func (r *SessionRequest) Close() {
	if r.pool != nil && r.callback != nil {
		r.pool.cancelRequest(r)
	}
	r.pool = nil
	r.callback = nil
	if r.session != nil {
		r.session.Close()
		r.session = nil
	}
}

func (r *SessionRequest) Request(ctx context.Context, destination url.SchemeHostPort, proxyChain base.ProxyChain, key base.NetworkAnonymizationKey, certVerifyFlags uint32, requestURL url.GURL, callback func(error)) error {
	disableCertVerificationNetworkFetches := certVerifyFlags&cert.VerifyDisableNetworkFetches != 0
	chromium.Check(disableCertVerificationNetworkFetches, "QUIC proxy requires network fetches disabled during certificate verification")
	r.sessionKey = core.NewSessionKey(base.HostPortPairFromURL(requestURL), proxyChain, key, disableCertVerificationNetworkFetches)
	rv := r.pool.requestSession(ctx, r.sessionKey, destination, certVerifyFlags, r)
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
	hostResolver     func(context.Context) (socket.ServiceEndpoint, error)
	sslClientContext *ssl.ClientContext
	params           Params

	closed bool
	// Own each HTTP/3 session by the transport used in ActiveSessions.
	allSessions           map[*core.Session]*Session
	activeCryptoConfigMap map[quicCryptoClientConfigKey]*quicCryptoClientConfigOwner
	recentCryptoConfigMap *chromium.LRUCache[quicCryptoClientConfigKey, *quicCryptoClientConfigOwner]
	activeJobs            map[core.SessionKey]*directJob
	clockSkewDetector     quicClockSkewDetector
}

func NewSessionPool(runner *chromium.SingleThreadTaskRunner, network socket.Network, client *ssl.ClientContext, properties *serverproperties.ServerProperties, params *Params) *SessionPool {
	if params == nil {
		params = NewParams()
	}
	s := &SessionPool{
		QuicSessionPool:   core.NewQuicSessionPool(properties),
		params:            *params,
		hostResolver:      network.Resolve,
		sslClientContext:  client,
		clockSkewDetector: quicClockSkewDetector{lastTicksTime: chromium.TimeTicksNow(), lastWallTime: chromium.TimeNow()},
	}
	s.Runner = runner
	s.Dial = network.Dial
	s.params.OriginsToForceQUICOn = append([]url.SchemeHostPort(nil), params.OriginsToForceQUICOn...)
	s.allSessions = make(map[*core.Session]*Session)
	s.activeCryptoConfigMap = make(map[quicCryptoClientConfigKey]*quicCryptoClientConfigOwner)
	s.recentCryptoConfigMap = chromium.NewLRUCache[quicCryptoClientConfigKey, *quicCryptoClientConfigOwner](maxRecentCryptoConfigs)
	s.activeJobs = make(map[core.SessionKey]*directJob)
	return s
}

// Each session has one alias. The outbound never pools by IP or DNS name.
func (s *SessionPool) findExistingSession(key core.SessionKey) *Session {
	session := s.allSessions[s.ActiveSessions[key]]
	// Session teardown can precede its posted OnSessionClosed notification.
	// Never offer a stale alias to a request or a completing attempt.
	if session != nil && session.GoingAway() {
		s.OnSessionGoingAway(session.Session)
		return nil
	}
	return session
}

func (s *SessionPool) hasActiveSession(key core.SessionKey) bool {
	return s.findExistingSession(key) != nil
}

func (s *SessionPool) requestSession(ctx context.Context, sessionKey core.SessionKey, destination url.SchemeHostPort, certVerifyFlags uint32, request *SessionRequest) error {
	if s.closed {
		return net.ErrClosed
	}

	if s.clockSkewDetector.clockSkewDetected(chromium.TimeTicksNow(), chromium.TimeNow()) {
		s.MarkAllActiveSessionsGoingAway()
	}
	if existingSession := s.findExistingSession(sessionKey); existingSession != nil {
		request.setSession(existingSession.createHandle())
		return nil
	}
	if activeJob := s.activeJobs[sessionKey]; activeJob != nil {
		activeJob.addRequest(request)
		return base.ERR_IO_PENDING
	}

	key := core.SessionAliasKey{Destination: destination, SessionKey: sessionKey}
	if !sessionKey.ProxyChain.IsDirect() {
		return base.ERR_UNEXPECTED
	}
	job := newDirectJob(s, key, s.createCryptoConfigHandle(newQuicCryptoClientConfigKey(sessionKey)), certVerifyFlags)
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
		session := s.allSessions[s.ActiveSessions[sessionKey]]
		if session == nil {
			return base.ERR_QUIC_PROTOCOL_ERROR
		}
		request.setSession(session.createHandle())
	}
	return rv
}

func (s *SessionPool) onSessionClosed(session *Session) {
	s.OnSessionGoingAway(session.Session)
	chromium.Check(s.allSessions[session.Session] == session, "unknown QUIC session")
	session.cryptoConfigHandle.release()
	delete(s.allSessions, session.Session)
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

// CloseSessionOnError removes the alias and the owning entry inline.
func (s *SessionPool) closeAllSessions(netError error, quicError uint32) {
	for _, connection := range s.ActiveSessions {
		s.allSessions[connection].closeSessionOnError(netError, quicError)
	}
	for _, session := range s.allSessions {
		session.closeSessionOnError(netError, quicError)
	}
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
	} else if rv == nil && s.ActiveSessions[key] == nil {
		rv = base.ERR_CONNECTION_CLOSED
	}
	if rv == nil {
		if !s.HasQuicEverWorkedOnCurrentNetwork() {
			s.SetHasQuicEverWorkedOnCurrentNetwork(true)
		}
		session := s.allSessions[s.ActiveSessions[key]]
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

func (s *SessionPool) createSessionAsync(ctx context.Context, callback func(*Session, error), key core.SessionAliasKey, certVerifyFlags uint32, requireConfirmation bool, endpoint socket.ServiceEndpoint) error {
	connectAndConfigureCallback := func(udp net.Conn, rv error) {
		s.finishCreateSession(callback, key, certVerifyFlags, requireConfirmation, endpoint, udp, rv)
	}
	s.ConnectAndConfigureSocket(ctx, connectAndConfigureCallback, endpoint.AddrPort, nil)
	return base.ERR_IO_PENDING
}

func (s *SessionPool) finishCreateSession(callback func(*Session, error), key core.SessionAliasKey, certVerifyFlags uint32, requireConfirmation bool, endpoint socket.ServiceEndpoint, udp net.Conn, rv error) {
	if rv != nil {
		callback(nil, rv)
		return
	}
	session, rv := s.createSessionHelper(key, certVerifyFlags, requireConfirmation, endpoint, udp)
	callback(session, rv)
}

// CreateSessionHelper takes ownership of a connected datagram socket.
// The direct job and the connection each own a crypto configuration handle.
func (s *SessionPool) createSessionHelper(key core.SessionAliasKey, certVerifyFlags uint32, requireConfirmation bool, endpoint socket.ServiceEndpoint, udp net.Conn) (*Session, error) {
	if s.closed {
		if udp != nil {
			base.CloseHost(s.Runner, udp, nil)
		}
		return nil, net.ErrClosed
	}
	if udp == nil {
		return nil, base.ERR_CONNECTION_CLOSED
	}

	random, err := core.NewQuicheRandom(nil)
	if err != nil {
		base.CloseHost(s.Runner, udp, nil)
		return nil, err
	}
	connectionID, err := core.CreateRandomConnectionID(random)
	if err != nil {
		base.CloseHost(s.Runner, udp, nil)
		return nil, err
	}
	cryptoConfigHandle := s.createCryptoConfigHandle(newQuicCryptoClientConfigKey(key.SessionKey))
	connection, err := core.NewConnection(udp, connectionID, random, s.Runner)
	if err != nil {
		cryptoConfigHandle.release()
		base.CloseHost(s.Runner, udp, nil)
		return nil, err
	}

	// All outbound sessions have SessionUsage::kProxy. A direct job
	// does not supply a separate session_max_packet_length.
	maxPacketLength := s.params.MaxPacketLength
	maxPacketLength += s.params.AdditionalProxyPacketLength
	connection.SetMaxPacketLength(maxPacketLength)

	config := s.Config
	s.ConfigureInitialRTTEstimate(key.SessionKey, &config)
	// net/base/features.cc kTryQuicByDefault and kQuicOptions.
	config.AddConnectionOptionsToSend([]uint32{core.MakeQuicTag('O', 'R', 'I', 'G')})

	connection.SetKeepAlivePingTimeout(s.PingTimeout)
	if !s.HasQuicEverWorkedOnCurrentNetwork() {
		requireConfirmation = true
	}

	session, err := newClientSession(connection, udp, s, key, &config, requireConfirmation, certVerifyFlags, cryptoConfigHandle, endpoint.ECHConfigList)
	if err != nil {
		cryptoConfigHandle.release()
		base.CloseHost(s.Runner, udp, nil)
		return nil, err
	}
	s.allSessions[connection] = session

	if err := session.initialize(); err != nil || connection.Err() != nil {
		connection.RequestClose(core.QUICConnectionCancelled, "initialization failed")
		session.SpdySession.Close()
		s.onSessionClosed(session)
		return nil, base.ERR_CONNECTION_CLOSED
	}
	// A port probe may change the local port, never the resolved peer.
	if s.params.AllowPortMigration {
		connection.EnablePortMigration(endpoint.AddrPort)
	}
	connection.SetOnClosed(session.onConnectionClosed)
	return session, nil
}

func (s *SessionPool) activateSession(key core.SessionAliasKey, session *Session) error {
	if s.closed {
		return net.ErrClosed
	}
	if session.err != nil || session.GoAwayReceived() {
		return base.ERR_CONNECTION_CLOSED
	}
	chromium.Check(s.ActiveSessions[key.SessionKey] == nil, "duplicate QUIC session")
	if err := session.SpdySession.Err(); err != nil {
		return err
	}
	s.ActivateAndMapSessionToAliasKey(session.Session, key)
	return nil
}
