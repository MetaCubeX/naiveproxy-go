// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/ssl_client_socket.cc in NaiveProxy v154.0.8037.49-5.

// Package ssl connects the TLS state machine to host sockets, trust policy and
// session caches.
package ssl

import (
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
)

// ClientSocket is the StreamSocket surface of a TLS connection used by
// HttpProxyConnectJob and SpdySession.
type ClientSocket interface {
	base.StreamSocket
	// Only a synchronous zero with no error is EOF. While pending, TLS
	// keeps just the callback and signals readiness with (0, nil).
	ReadIfReady(p []byte, callback func(int, error)) (int, error)
	IsConnected() bool
	IsConnectedAndIdle() bool
	NegotiatedProtocol() string
	PeerApplicationSettings() []byte
	GetSSLInfo(*Info) bool
}

func serializeNextProtos(nextProtos []string) []byte {
	var wireProtos []byte
	for _, proto := range nextProtos {
		if len(proto) > 255 {
			continue
		}
		if len(proto) == 0 {
			continue
		}
		wireProtos = append(wireProtos, byte(len(proto)))
		wireProtos = append(wireProtos, proto...)
	}
	return wireProtos
}

type ClientContext struct {
	ContextConfig
	sslConfigService      ConfigService
	certVerifier          *cert.Verifier
	sslClientSessionCache *ClientSessionCache

	Runner          *chromium.SingleThreadTaskRunner
	certificateTime func() time.Time // Optional verifier clock, independent of BoringSSL sessions.
}

// NewClientContext borrows the network session's services. A nil session
// cache disables TLS resumption over TCP.
func NewClientContext(sslConfigService ConfigService, certVerifier *cert.Verifier, sslClientSessionCache *ClientSessionCache) *ClientContext {
	c := &ClientContext{
		sslConfigService:      sslConfigService,
		certVerifier:          certVerifier,
		sslClientSessionCache: sslClientSessionCache,
	}
	if c.sslConfigService != nil {
		c.ContextConfig = c.sslConfigService.GetSSLContextConfig()
	} else {
		c.ContextConfig = newSSLContextConfig()
	}
	return c
}

func (c *ClientContext) getEchMode(hostname string) base.EchMode {
	if c.sslConfigService != nil {
		return c.sslConfigService.GetEchMode(hostname)
	}
	return base.EchOpportunistic
}

func (c *ClientContext) IsEchEnabled(hostname string) bool {
	return c.getEchMode(hostname) != base.EchDisabled
}

// CreateSSLClientSocket takes ownership of the transport. Its caller
// connects the TLS socket and must close it even if the handshake fails.
func (c *ClientContext) CreateSSLClientSocket(conn *base.HostStream, hostAndPort base.HostPortPair, config SocketConfig) *Conn {
	return newSSLClientSocket(c, conn, hostAndPort, config)
}
