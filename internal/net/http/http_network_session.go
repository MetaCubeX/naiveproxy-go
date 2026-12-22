// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_network_session.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/net/quic"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

const (
	spdySessionMaxRecvWindowSize = 15 * 1024 * 1024
	spdyStreamMaxRecvWindowSize  = 6 * 1024 * 1024
	spdyDisablePush              = 0
	maxHeaderTableSize           = 64 * 1024
	maxHeaderListSize            = 256 * 1024
)

func addDefaultHTTP2Settings(http2Settings wire.SettingsMap) wire.SettingsMap {
	// The C++ helper takes the settings by value.
	settings := make(wire.SettingsMap, len(http2Settings))
	for id, value := range http2Settings {
		settings[id] = value
	}
	settings[decoder.EnablePush] = spdyDisablePush
	if _, ok := settings[decoder.HeaderTableSize]; !ok {
		settings[decoder.HeaderTableSize] = maxHeaderTableSize
	}
	if _, ok := settings[decoder.InitialWindowSize]; !ok {
		settings[decoder.InitialWindowSize] = spdyStreamMaxRecvWindowSize
	}
	if _, ok := settings[decoder.MaxHeaderListSize]; !ok {
		settings[decoder.MaxHeaderListSize] = maxHeaderListSize
	}
	return settings
}

type NetworkSessionParams struct {
	SpdySessionMaxRecvWindowSize int
	HTTP2Settings                wire.SettingsMap

	// Naive sets process-wide pool limits before creating its request context.
	// A library client has its own pools.
	SocketPoolLimits socket.PoolLimits
}

func NewNetworkSessionParams() NetworkSessionParams {
	return NetworkSessionParams{
		SpdySessionMaxRecvWindowSize: spdySessionMaxRecvWindowSize,
		HTTP2Settings:                make(wire.SettingsMap),
	}
}

// NetworkSessionContext holds the services of one client. Its single
// configured chain replaces the browser proxy resolution service.
type NetworkSessionContext struct {
	Runner              *chromium.SingleThreadTaskRunner
	ClientSocketFactory socket.ClientSocketFactory
	CertVerifier        *cert.Verifier
	ProxyDelegate       ProxyDelegate
	Chain               base.ProxyChain
	SSLConfigService    ssl.ConfigService
	QuicParams          *quic.Params
}

// NetworkSession owns one proxy's connection pools and the QUIC network
// state. Only the transient NetworkAnonymizationKey varies in the session
// keys for this single-hop client.
type NetworkSession struct {
	httpServerProperties    *serverproperties.ServerProperties
	httpAuthHandlerFactory  authHandlerFactory
	HTTPAuthCache           *AuthCache
	sslClientContext        *ssl.ClientContext
	NormalSocketPoolManager *socket.PoolManager
	quicSessionPool         *quic.SessionPool
	spdySessionPool         *spdySessionPool
	nextProtos              []string
	applicationSettings     map[string][]byte
	NetworkSessionContext

	closed bool
}

func NewNetworkSession(params NetworkSessionParams, context NetworkSessionContext) *NetworkSession {
	s := &NetworkSession{
		httpServerProperties:   serverproperties.NewServerProperties(),
		httpAuthHandlerFactory: createDefaultAuthHandlerFactory(),
		HTTPAuthCache:          NewAuthCache(false),
		sslClientContext:       ssl.NewClientContext(context.SSLConfigService, context.CertVerifier, ssl.NewClientSessionCache()),
		NetworkSessionContext:  context,
	}
	s.sslClientContext.Runner = s.Runner
	s.quicSessionPool = quic.NewSessionPool(s.Runner, context.SSLConfigService, context.ClientSocketFactory,
		context.CertVerifier, s.httpServerProperties, context.QuicParams)
	s.spdySessionPool = newSpdySessionPool(s.Runner, s.httpServerProperties,
		params.SpdySessionMaxRecvWindowSize, addDefaultHTTP2Settings(params.HTTP2Settings))
	s.NormalSocketPoolManager = socket.NewPoolManager(s.Runner, params.SocketPoolLimits)
	// Both HTTP/2 and kAlpsForHttp2 are enabled in the pinned build.
	s.nextProtos = append(s.nextProtos, "h2")
	s.applicationSettings = map[string][]byte{"h2": {}}
	s.nextProtos = append(s.nextProtos, "http/1.1")
	return s
}

func (s *NetworkSession) Close() {
	s.Runner.Call(func() {
		s.closed = true
		s.spdySessionPool.Close()
	})
	s.quicSessionPool.Close()
	s.NormalSocketPoolManager.Close()
	s.Runner.Close()
}

func (s *NetworkSession) GetSocketPool() *socket.Pool {
	return s.NormalSocketPoolManager.GetSocketPool(s.Chain)
}

func (s *NetworkSession) CloseIdleConnections() {
	s.NormalSocketPoolManager.CloseIdleSockets()
	s.spdySessionPool.CloseCurrentIdleSessions()
}
