// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/{quic_session_pool,quic_session_attempt,quic_chromium_client_session}.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"errors"
	"net"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/net/quic"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func setInitialRTTEstimate(estimate time.Duration, config *quicConfig) {
	if estimate != 0 {
		config.initialRoundTripTimeUS.setSendValue(uint64(estimate.Microseconds()))
	}
}

// QuicSessionPool::config_ is constant across proxy clients. Copy this
// template before adding any connection options or negotiated parameters.
var quicSessionPoolConfig = initializeQuicConfig()

// QuicSessionPool holds the network state shared by the keys of one
// client. The pool and its sessions run on the same network sequence.
type QuicSessionPool struct {
	Runner                          *chromium.SingleThreadTaskRunner
	httpServerProperties            *serverproperties.ServerProperties
	everWorked                      bool
	pingTimeout, reducedPingTimeout time.Duration
}

func NewQuicSessionPool(properties *serverproperties.ServerProperties) *QuicSessionPool {
	return &QuicSessionPool{httpServerProperties: properties, pingTimeout: pingTimeout, reducedPingTimeout: reducedPingTimeout}
}

func (p *QuicSessionPool) HasQuicEverWorkedOnCurrentNetwork() bool {
	return p.everWorked
}

// SetHasQuicEverWorkedOnCurrentNetwork is called on handshake completion
// and successful pool job completion, and reset on a network change.
func (p *QuicSessionPool) SetHasQuicEverWorkedOnCurrentNetwork(worked bool) {
	p.everWorked = worked
}

// WasQuicRecentlyBroken is sampled by QuicSessionAttempt before creating
// the UDP socket. A concurrent session can drain while dialing.
func (p *QuicSessionPool) WasQuicRecentlyBroken(key quic.SessionKey) bool {
	if p == nil {
		return false
	}
	alternativeService := base.HostPortPair{Host: key.ServerID.Host, Port: key.ServerID.Port}
	return p.httpServerProperties.WasAlternativeServiceRecentlyBroken(alternativeService, key.NetworkAnonymizationKey)
}

func (p *QuicSessionPool) closeSocket(socket net.Conn) {
	if p != nil && p.Runner != nil {
		base.CloseHost(p.Runner, socket, nil)
	} else {
		_ = socket.Close()
	}
}

// NewClientSession constructs the transport in QuicSessionPool::CreateSessionHelper.
// It takes ownership of udp. The caller adds the session to all_sessions_
// before calling Initialize and opening the HTTP/3 static streams.
func (p *QuicSessionPool) NewClientSession(udp net.Conn, key quic.SessionKey, requireConfirmation bool, cryptoConfig *qcrypto.ClientConfig) (*Session, error) {
	if udp == nil {
		return nil, errors.New("quic: missing datagram connection")
	}
	random, err := newQuicheRandom(nil)
	if err != nil {
		p.closeSocket(udp)
		return nil, err
	}
	var cid [defaultConnectionIDLength]byte
	if err := random.randBytes(cid[:]); err != nil {
		p.closeSocket(udp)
		return nil, err
	}
	server := connectionID(cid[:])
	now := time.Now()
	s := &Session{
		local:  udp.LocalAddr(),
		remote: udp.RemoteAddr(),
		done:   make(chan struct{}),
	}
	if p != nil {
		s.alarmFactory = quicChromiumAlarmFactory{taskRunner: p.Runner}
	}
	if err := s.quicConnection.initialize(random, server, now); err != nil {
		p.closeSocket(udp)
		return nil, err
	}
	s.setMaxPacketLength(defaultMaxPacketSize)
	config := quicSessionPoolConfig
	requireConfirmation = p.configureSessionAttempt(key, &s.quicConnection, &config, requireConfirmation)
	if err := s.constructClientSession(p, key, udp, &config, requireConfirmation, cryptoConfig); err != nil {
		p.closeSocket(udp)
		return nil, err
	}
	return s, nil
}

// CreateSessionHelper runs after the UDP socket is connected. The host
// supplies no cached address, network-change event or connection type.
func (p *QuicSessionPool) configureSessionAttempt(key quic.SessionKey, conn *quicConnection, config *quicConfig, requireConfirmation bool) bool {
	if p != nil {
		p.configureInitialRTTEstimate(key, config)
	}
	// net/base/features.cc kTryQuicByDefault and kQuicOptions.
	config.connectionOptionsToSend = []uint32{makeQuicTag('O', 'R', 'I', 'G')}
	if p == nil {
		return requireConfirmation
	}
	conn.setKeepAlivePingTimeout(p.pingTimeout)
	if !p.everWorked {
		requireConfirmation = true
	}
	return requireConfirmation
}

func (p *QuicSessionPool) configureInitialRTTEstimate(key quic.SessionKey, config *quicConfig) {
	srtt := p.getServerNetworkStatsSmoothedRTT(key)
	if srtt > 0 {
		setInitialRTTEstimate(srtt, config)
		return
	}
	setInitialRTTEstimate(0, config)
}

func (p *QuicSessionPool) getServerNetworkStatsSmoothedRTT(key quic.SessionKey) time.Duration {
	if !key.ProxyChain.IsDirect() {
		return 0
	}
	server := url.CheckedHTTPSOrigin(key.ServerID.Host, key.ServerID.Port)
	stats := p.httpServerProperties.GetServerNetworkStats(server, key.NetworkAnonymizationKey)
	if stats == nil {
		return 0
	}
	return stats.SRTT
}

// Activate registers the active alias after a successful session attempt.
// Only active aliases mark a service recently broken on early failure.
func (s *Session) Activate() error {
	if s.err != nil {
		return s.err
	}
	s.poolActive = true
	return nil
}

// OnSessionGoingAway removes the active alias when the pool rotates
// sessions after a clock change. The old session can still serve its
// existing streams and requests that are waiting for stream credit.
func (s *Session) OnSessionGoingAway() {
	if s.poolActive {
		s.onSessionGoingAway()
	}
}

// NotifySessionGoingAway is called on HTTP/3 GOAWAY, while existing
// streams may still be draining. OnSessionClosed also processes the
// session, including when there was no previous GOAWAY.
func (s *Session) NotifySessionGoingAway() {
	if s.err == nil {
		// Only new requests are refused. A queued request is cancelled
		// by its owner or by OnConnectionClosed, not by GOAWAY.
		s.notifyFactoryOfSessionGoingAway()
	}
}

// QuicSessionPool::OnBlackholeAfterHandshakeConfirmed changes the
// interval only for future sessions. Both QuicParams defaults are 15s.
func (p *QuicSessionPool) onBlackholeAfterHandshakeConfirmed() {
	if p.pingTimeout > p.reducedPingTimeout {
		p.pingTimeout = p.reducedPingTimeout
	}
}

// An active session has a single alias. Process it before the original
// server ID, which is also processed on a close following GOAWAY.
func (s *Session) onSessionGoingAway() {
	p := s.pool
	if p != nil {
		if s.poolActive {
			p.processGoingAwaySession(s, true)
		}
		p.processGoingAwaySession(s, false)
	}
	s.poolActive = false
}

func (p *QuicSessionPool) processGoingAwaySession(session *Session, sessionWasActive bool) {
	stats := session.getStats()
	key := session.sessionKey
	alternativeService := base.HostPortPair{Host: key.ServerID.Host, Port: key.ServerID.Port}
	server := url.CheckedHTTPSOrigin(key.ServerID.Host, key.ServerID.Port)
	// Explicit proxies never enter the timed broken-service list.
	recordNetworkStats := key.ProxyChain.IsDirect()
	if session.cryptoStream.oneRTTKeysAvailable() {
		p.httpServerProperties.ConfirmAlternativeService(alternativeService, key.NetworkAnonymizationKey)
		if recordNetworkStats {
			networkStats := serverproperties.ServerNetworkStats{
				SRTT:              time.Duration(stats.srttUS) * time.Microsecond,
				BandwidthEstimate: int64(stats.estimatedBandwidth),
			}
			p.httpServerProperties.SetServerNetworkStats(server, key.NetworkAnonymizationKey, networkStats)
		}
		return
	}
	if recordNetworkStats {
		p.httpServerProperties.ClearServerNetworkStats(server, key.NetworkAnonymizationKey)
	}
	if !sessionWasActive {
		return
	}
	p.httpServerProperties.MarkAlternativeServiceRecentlyBroken(alternativeService, key.NetworkAnonymizationKey)
}
