// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_network_session.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"context"
	"net"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/net/http2"
	"github.com/metacubex/naiveproxy-go/internal/net/http3"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

// NetworkSessionContext holds the services of one client. Its single
// configured chain replaces the browser proxy resolution service.
type NetworkSessionContext struct {
	Runner               *chromium.SingleThreadTaskRunner
	ClientSocketFactory  ClientSocketFactory
	CertVerifier         *cert.Verifier
	ProxyDelegate        ProxyDelegate
	Chain                base.ProxyChain
	SSLConfigService     ssl.ConfigService
	OriginsToForceQUICOn map[url.SchemeHostPort]struct{}
}

type ClientSocketFactory interface {
	ConnectTCP(context.Context, *socket.ConnectState, *chromium.SingleThreadTaskRunner, func(net.Conn, error)) (net.Conn, error)
	ConnectSSL(context.Context, *socket.ConnectState, *ssl.ClientContext, socket.SSLSocketParams, func(ssl.ClientSocket, error)) (ssl.ClientSocket, error)
	DatagramNetwork() socket.Network
}

// SpdySessionPool is the part of net::SpdySessionPool used by proxy jobs.
type SpdySessionPool interface {
	FindAvailableSession(http2.SessionKey) spdy.Session
	CreateAvailableSessionFromSocket(http2.SessionKey, ssl.ClientSocket) (spdy.Session, error)
	CloseCurrentIdleSessions()
	CloseAllSessions()
}

// NetworkSession owns one proxy's connection pools and the QUIC network
// state. Only the transient NetworkAnonymizationKey varies in the session
// keys for this single-hop client.
type NetworkSession struct {
	httpServerProperties    *serverproperties.ServerProperties
	httpAuthHandlerFactory  authHandlerFactory
	nextProtos              []string
	applicationSettings     map[string][]byte
	HTTPAuthCache           *AuthCache
	sslClientContext        *ssl.ClientContext
	quicSessionPool         *http3.SessionPool
	SpdySessionPool         SpdySessionPool
	NormalSocketPoolManager *socket.PoolManager
	NetworkSessionContext

	closed bool
}

func NewNetworkSession(limits socket.PoolLimits, context NetworkSessionContext) *NetworkSession {
	s := &NetworkSession{
		httpServerProperties:   serverproperties.NewServerProperties(),
		httpAuthHandlerFactory: createDefaultAuthHandlerFactory(),
		HTTPAuthCache:          NewAuthCache(false),
		NetworkSessionContext:  context,
	}
	if s.Chain.Length() > 0 && s.Chain.Last().IsSecureHTTPLike() {
		s.sslClientContext = ssl.NewClientContext(context.SSLConfigService, context.CertVerifier)
		s.sslClientContext.Runner = s.Runner
	}
	var network socket.Network
	if s.Chain.Length() > 0 && s.Chain.Last().IsQUIC() && context.ClientSocketFactory != nil {
		network = context.ClientSocketFactory.DatagramNetwork()
	}
	s.quicSessionPool = http3.NewSessionPool(s.Runner, network, s.sslClientContext, s.httpServerProperties, context.OriginsToForceQUICOn)
	s.SpdySessionPool = http2.NewSessionPool(s.Runner, s.httpServerProperties)
	s.NormalSocketPoolManager = socket.NewPoolManager(s.Runner, limits)
	// Both HTTP/2 and kAlpsForHttp2 are enabled in the pinned build.
	s.nextProtos = append(s.nextProtos, "h2")
	s.applicationSettings = map[string][]byte{"h2": {}}
	s.nextProtos = append(s.nextProtos, "http/1.1")
	return s
}

func (s *NetworkSession) Close() {
	s.Runner.Call(func() {
		s.closed = true
		s.SpdySessionPool.CloseAllSessions()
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
	s.SpdySessionPool.CloseCurrentIdleSessions()
}
