// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/{quic_session_pool,quic_session_attempt,quic_chromium_client_session}.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"context"
	"net"
	"net/netip"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func setInitialRTTEstimate(estimate time.Duration, config *QuicConfig) {
	if estimate != 0 {
		config.initialRoundTripTimeUS.setSendValue(uint64(estimate.Microseconds()))
	}
}

// QuicSessionPool holds the network state shared by the keys of one
// client. The pool and its sessions run on the same network sequence.
type QuicSessionPool struct {
	Dial                            func(context.Context, string, netip.AddrPort) (net.Conn, error)
	Runner                          *chromium.SingleThreadTaskRunner
	httpServerProperties            *serverproperties.ServerProperties
	ActiveSessions                  map[SessionKey]*Session
	everWorked                      bool
	Config                          QuicConfig
	PingTimeout, reducedPingTimeout time.Duration
}

func NewQuicSessionPool(properties *serverproperties.ServerProperties) *QuicSessionPool {
	return &QuicSessionPool{
		httpServerProperties: properties,
		ActiveSessions:       make(map[SessionKey]*Session),
		Config:               initializeQuicConfig(),
		PingTimeout:          pingTimeout,
		reducedPingTimeout:   reducedPingTimeout,
	}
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
func (p *QuicSessionPool) WasQuicRecentlyBroken(key SessionKey) bool {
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

func (p *QuicSessionPool) ConfigureInitialRTTEstimate(key SessionKey, config *QuicConfig) {
	srtt := p.getServerNetworkStatsSmoothedRTT(key)
	if srtt > 0 {
		setInitialRTTEstimate(srtt, config)
		return
	}
	setInitialRTTEstimate(0, config)
}

func (p *QuicSessionPool) getServerNetworkStatsSmoothedRTT(key SessionKey) time.Duration {
	if !key.ProxyChain.IsDirect() {
		return 0
	}
	server := url.NewSchemeHostPort("https", key.ServerID.Host, key.ServerID.Port)
	stats := p.httpServerProperties.GetServerNetworkStats(server, key.NetworkAnonymizationKey)
	if stats == nil {
		return 0
	}
	return stats.SRTT
}

// QuicSessionPool::OnBlackholeAfterHandshakeConfirmed changes the
// interval only for future sessions. Both QuicParams defaults are 15s.
func (p *QuicSessionPool) onBlackholeAfterHandshakeConfirmed() {
	if p.PingTimeout > p.reducedPingTimeout {
		p.PingTimeout = p.reducedPingTimeout
	}
}

// An outbound session can have just one alias. A draining session and its
// replacement may share a key. Only the owner can remove the active alias.
func (p *QuicSessionPool) OnSessionGoingAway(session *Session) {
	key := session.sessionKey
	if p.ActiveSessions[key] == session {
		delete(p.ActiveSessions, key)
		p.processGoingAwaySession(session, true)
	}
	p.processGoingAwaySession(session, false)
}

// Only active aliases are retired on clock skew. Their existing streams
// and requests waiting for stream credit can still run to completion.
func (p *QuicSessionPool) MarkAllActiveSessionsGoingAway() {
	for _, session := range p.ActiveSessions {
		p.OnSessionGoingAway(session)
	}
}

func (p *QuicSessionPool) ActivateAndMapSessionToAliasKey(session *Session, key SessionAliasKey) {
	p.ActiveSessions[key.SessionKey] = session
}

func (p *QuicSessionPool) processGoingAwaySession(session *Session, sessionWasActive bool) {
	stats := session.getStats()
	key := session.sessionKey
	alternativeService := base.HostPortPair{Host: key.ServerID.Host, Port: key.ServerID.Port}
	server := url.NewSchemeHostPort("https", key.ServerID.Host, key.ServerID.Port)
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
