// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_session_pool.cc in NaiveProxy v154.0.8037.49-5.

package quic

import (
	"context"
	"net"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func setInitialRTTEstimate(estimate time.Duration, config *core.QuicConfig) {
	if estimate != 0 {
		config.SetInitialRoundTripTimeUSToSend(uint64(estimate.Microseconds()))
	}
}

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
	sessionKey        SessionKey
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
	r.sessionKey = NewSessionKey(base.HostPortPairFromURL(requestURL), proxyChain, key, disableCertVerificationNetworkFetches)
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
	everWorked           bool
	clientSocketFactory  socket.ClientSocketFactory
	httpServerProperties *serverproperties.ServerProperties
	certVerifier         *cert.Verifier
	randomGenerator      *core.QuicheRandom
	params               Params
	clockSkewDetector    quicClockSkewDetector

	// allSessions continues to own draining sessions after their alias
	// is removed from activeSessions.
	allSessions                     map[*Session]struct{}
	activeSessions                  map[SessionKey]*Session
	activeCryptoConfigMap           map[quicCryptoClientConfigKey]*quicCryptoClientConfigOwner
	recentCryptoConfigMap           *chromium.LRUCache[quicCryptoClientConfigKey, *quicCryptoClientConfigOwner]
	config                          core.QuicConfig
	activeJobs                      map[SessionKey]*directJob
	pingTimeout, reducedPingTimeout time.Duration
	Runner                          *chromium.SingleThreadTaskRunner
	sslConfigService                ssl.ConfigService
	closed                          bool
}

func NewSessionPool(runner *chromium.SingleThreadTaskRunner, sslConfigService ssl.ConfigService, factory socket.ClientSocketFactory, certVerifier *cert.Verifier, properties *serverproperties.ServerProperties, params *Params) *SessionPool {
	if params == nil {
		params = NewParams()
	}
	s := &SessionPool{
		clientSocketFactory:   factory,
		httpServerProperties:  properties,
		certVerifier:          certVerifier,
		randomGenerator:       core.NewQuicheRandom(nil),
		params:                *params,
		clockSkewDetector:     quicClockSkewDetector{lastTicksTime: chromium.TimeTicksNow(), lastWallTime: chromium.TimeNow()},
		allSessions:           make(map[*Session]struct{}),
		activeSessions:        make(map[SessionKey]*Session),
		activeCryptoConfigMap: make(map[quicCryptoClientConfigKey]*quicCryptoClientConfigOwner),
		recentCryptoConfigMap: chromium.NewLRUCache[quicCryptoClientConfigKey, *quicCryptoClientConfigOwner](maxRecentCryptoConfigs),
		config:                initializeQuicConfig(params),
		activeJobs:            make(map[SessionKey]*directJob),
		pingTimeout:           core.PingTimeout,
		reducedPingTimeout:    params.ReducedPingTimeout,
		Runner:                runner,
		sslConfigService:      sslConfigService,
	}
	s.params.OriginsToForceQUICOn = append([]url.SchemeHostPort(nil), params.OriginsToForceQUICOn...)
	return s
}

// Close mirrors ~QuicSessionPool. Stop attempts before releasing sessions
// they may still be initializing. Only pool destruction clears cached configs.
func (s *SessionPool) Close() {
	s.cancelAndWaitForJobs()
	s.closeAllSessionsAndWait(base.ERR_ABORTED, core.QUICConnectionCancelled)
	s.Runner.Call(s.recentCryptoConfigMap.Clear)
}

// Each session has one alias. The outbound never pools by IP or DNS name.
func (s *SessionPool) findExistingSession(key SessionKey) *Session {
	return s.activeSessions[key]
}

func (s *SessionPool) requestSession(ctx context.Context, sessionKey SessionKey, destination url.SchemeHostPort, certVerifyFlags uint32, request *SessionRequest) error {
	if s.closed {
		return net.ErrClosed
	}

	if s.clockSkewDetector.clockSkewDetected(chromium.TimeTicksNow(), chromium.TimeNow()) {
		s.markAllActiveSessionsGoingAway()
	}
	if existingSession := s.findExistingSession(sessionKey); existingSession != nil {
		request.setSession(existingSession.createHandle())
		return nil
	}
	if activeJob := s.activeJobs[sessionKey]; activeJob != nil {
		activeJob.addRequest(request)
		return base.ERR_IO_PENDING
	}

	key := SessionAliasKey{Destination: destination, SessionKey: sessionKey}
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
		session := s.activeSessions[sessionKey]
		if session == nil {
			return base.ERR_QUIC_PROTOCOL_ERROR
		}
		request.setSession(session.createHandle())
	}
	return rv
}

// An outbound session can have just one alias. A draining session and its
// replacement may share a key. Only the owner can remove the active alias.
func (s *SessionPool) onSessionGoingAway(session *Session) {
	key := session.sessionAliasKey.SessionKey
	if s.activeSessions[key] == session {
		delete(s.activeSessions, key)
		s.processGoingAwaySession(session, true)
	}
	s.processGoingAwaySession(session, false)
}

func (s *SessionPool) onSessionClosed(session *Session) {
	s.onSessionGoingAway(session)
	_, owned := s.allSessions[session]
	chromium.Check(owned, "unknown QUIC session")
	delete(s.allSessions, session)
	session.destroy()
}

// QuicSessionPool::OnBlackholeAfterHandshakeConfirmed changes the
// interval only for future sessions. Both QuicParams defaults are 15s.
func (s *SessionPool) onBlackholeAfterHandshakeConfirmed() {
	if s.pingTimeout > s.reducedPingTimeout {
		s.pingTimeout = s.reducedPingTimeout
	}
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

// CloseSessionOnError removes the alias and the owning entry inline.
func (s *SessionPool) closeAllSessions(netError error, quicError uint32) {
	for _, session := range s.activeSessions {
		session.closeSessionOnError(netError, quicError)
	}
	for session := range s.allSessions {
		session.closeSessionOnError(netError, quicError)
	}
}

func (s *SessionPool) hasQuicEverWorkedOnCurrentNetwork() bool {
	return s.everWorked
}

// setHasQuicEverWorkedOnCurrentNetwork is called on handshake completion
// and successful pool job completion, and reset on a network change.
func (s *SessionPool) setHasQuicEverWorkedOnCurrentNetwork(worked bool) {
	s.everWorked = worked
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
		if !s.hasQuicEverWorkedOnCurrentNetwork() {
			s.setHasQuicEverWorkedOnCurrentNetwork(true)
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

func (s *SessionPool) hasActiveSession(key SessionKey) bool {
	_, active := s.activeSessions[key]
	return active
}

func (s *SessionPool) createSessionAsync(ctx context.Context, callback func(*Session, error), key SessionAliasKey, certVerifyFlags uint32, requireConfirmation bool, endpoint socket.ServiceEndpoint) error {
	connectAndConfigureCallback := func(udp net.Conn, rv error) {
		s.finishCreateSession(callback, key, certVerifyFlags, requireConfirmation, endpoint, udp, rv)
	}
	s.connectAndConfigureSocket(ctx, connectAndConfigureCallback, endpoint.AddrPort, nil)
	return base.ERR_IO_PENDING
}

func (s *SessionPool) finishCreateSession(callback func(*Session, error), key SessionAliasKey, certVerifyFlags uint32, requireConfirmation bool, endpoint socket.ServiceEndpoint, udp net.Conn, rv error) {
	if rv != nil {
		callback(nil, rv)
		return
	}
	session, rv := s.createSessionHelper(key, certVerifyFlags, requireConfirmation, endpoint, udp)
	callback(session, rv)
}

// CreateSessionHelper takes ownership of a connected datagram socket.
// The direct job and the connection each own a crypto configuration handle.
func (s *SessionPool) createSessionHelper(key SessionAliasKey, certVerifyFlags uint32, requireConfirmation bool, endpoint socket.ServiceEndpoint, udp net.Conn) (*Session, error) {
	// The socket belongs to this call until the session takes ownership.
	defer func() {
		if udp != nil {
			base.CloseHost(s.Runner, udp, nil)
		}
	}()
	if s.closed {
		return nil, net.ErrClosed
	}
	if udp == nil {
		return nil, base.ERR_CONNECTION_CLOSED
	}

	connectionID, err := core.CreateRandomConnectionID(s.randomGenerator)
	if err != nil {
		return nil, err
	}
	cryptoConfigHandle := s.createCryptoConfigHandle(newQuicCryptoClientConfigKey(key.SessionKey))
	connection, err := core.NewConnection(udp, connectionID, s.randomGenerator, s.Runner)
	if err != nil {
		cryptoConfigHandle.release()
		return nil, err
	}

	// All outbound sessions have SessionUsage::kProxy. A direct job
	// does not supply a separate session_max_packet_length.
	maxPacketLength := s.params.MaxPacketLength
	maxPacketLength += s.params.AdditionalProxyPacketLength
	connection.SetMaxPacketLength(maxPacketLength)

	config := s.config
	s.configureInitialRTTEstimate(key.SessionKey, &config)
	// net/base/features.cc kTryQuicByDefault and kQuicOptions.
	config.AddConnectionOptionsToSend([]uint32{core.MakeQuicTag('O', 'R', 'I', 'G')})

	connection.SetKeepAlivePingTimeout(s.pingTimeout)
	if !s.hasQuicEverWorkedOnCurrentNetwork() {
		requireConfirmation = true
	}

	session, err := newClientSession(connection, udp, s, key, &config, requireConfirmation, certVerifyFlags, cryptoConfigHandle, endpoint.ECHConfigList)
	if err != nil {
		cryptoConfigHandle.release()
		return nil, err
	}
	udp = nil
	// A port probe may change the local port, never the resolved peer.
	if s.params.AllowPortMigration && key.SessionKey.ProxyChain.IsDirect() && s.clientSocketFactory != nil {
		connection.EnablePortMigration(endpoint.AddrPort, s.connectAndConfigureSocket)
	}
	s.allSessions[session] = struct{}{}
	connection.Client = session

	if err := session.initialize(); err != nil || !session.IsConnected() {
		connection.RequestClose(core.QUICConnectionCancelled, "initialization failed")
		return nil, base.ERR_CONNECTION_CLOSED
	}
	return session, nil
}

func (s *SessionPool) activateSession(key SessionAliasKey, session *Session) error {
	if s.closed {
		return net.ErrClosed
	}
	if session.err != nil || session.GoAwayReceived() {
		return base.ERR_CONNECTION_CLOSED
	}
	chromium.Check(s.activeSessions[key.SessionKey] == nil, "duplicate QUIC session")
	if err := session.SpdySession.Err(); err != nil {
		return err
	}
	s.activateAndMapSessionToAliasKey(session, key)
	return nil
}

// Only active aliases are retired on clock skew. Their existing streams
// and requests waiting for stream credit can still run to completion.
func (s *SessionPool) markAllActiveSessionsGoingAway() {
	for _, session := range s.activeSessions {
		s.onSessionGoingAway(session)
	}
}

func (s *SessionPool) configureInitialRTTEstimate(key SessionKey, config *core.QuicConfig) {
	srtt := s.getServerNetworkStatsSmoothedRTT(key)
	if srtt > 0 {
		setInitialRTTEstimate(srtt, config)
		return
	}
	setInitialRTTEstimate(0, config)
}

func (s *SessionPool) getServerNetworkStatsSmoothedRTT(key SessionKey) time.Duration {
	if !key.ProxyChain.IsDirect() {
		return 0
	}
	server := url.NewSchemeHostPort("https", key.ServerID.Host, key.ServerID.Port)
	stats := s.httpServerProperties.GetServerNetworkStats(server, key.NetworkAnonymizationKey)
	if stats == nil {
		return 0
	}
	return stats.SRTT
}

// wasQuicRecentlyBroken is sampled by QuicSessionAttempt before creating
// the UDP socket. A concurrent session can drain while dialing.
func (s *SessionPool) wasQuicRecentlyBroken(key SessionKey) bool {
	alternativeService := base.HostPortPair{Host: key.ServerID.Host, Port: key.ServerID.Port}
	return s.httpServerProperties.WasAlternativeServiceRecentlyBroken(alternativeService, key.NetworkAnonymizationKey)
}

func (s *SessionPool) processGoingAwaySession(session *Session, sessionWasActive bool) {
	if s.httpServerProperties == nil {
		return
	}
	stats := session.GetStats()
	key := session.sessionAliasKey.SessionKey
	alternativeService := base.HostPortPair{Host: key.ServerID.Host, Port: key.ServerID.Port}
	server := url.NewSchemeHostPort("https", key.ServerID.Host, key.ServerID.Port)
	// An explicit proxy can be marked recently broken but is never
	// disabled as an advertised alternative service.
	recordNetworkStats := key.ProxyChain.IsDirect()
	if session.OneRTTKeysAvailable() {
		s.httpServerProperties.ConfirmAlternativeService(alternativeService, key.NetworkAnonymizationKey)
		if recordNetworkStats {
			networkStats := serverproperties.ServerNetworkStats{
				SRTT:              time.Duration(stats.SRTTUS) * time.Microsecond,
				BandwidthEstimate: int64(stats.EstimatedBandwidth),
			}
			s.httpServerProperties.SetServerNetworkStats(server, key.NetworkAnonymizationKey, networkStats)
		}
		return
	}
	if recordNetworkStats {
		s.httpServerProperties.ClearServerNetworkStats(server, key.NetworkAnonymizationKey)
	}
	if !sessionWasActive {
		return
	}
	s.httpServerProperties.MarkAlternativeServiceRecentlyBroken(alternativeService, key.NetworkAnonymizationKey)
}

func (s *SessionPool) activateAndMapSessionToAliasKey(session *Session, key SessionAliasKey) {
	s.activeSessions[key.SessionKey] = session
}
