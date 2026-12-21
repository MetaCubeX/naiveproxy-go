// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go bindings for net/http/http_network_session.cc and net/socket/ssl_client_socket.cc in NaiveProxy v154.0.8037.49-5.

// Package ssl connects the TLS state machine to host sockets, trust policy and
// session caches.
package ssl

import (
	"bytes"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
)

type ClientContext struct {
	Runner           *chromium.SingleThreadTaskRunner
	sslConfigService ConfigService
	verifier         *cert.Verifier
	cache            *clientSessionCache
	sslContextConfig
	certificateTime func() time.Time // Optional verifier clock, independent of BoringSSL sessions.
}

func NewClientContext(service ConfigService, verifier *cert.Verifier) *ClientContext {
	c := &ClientContext{sslConfigService: service, verifier: verifier, cache: newClientSessionCache()}
	if c.sslConfigService != nil {
		c.sslContextConfig = c.sslConfigService.getSSLContextConfig()
	} else {
		c.sslContextConfig = newSSLContextConfig()
	}
	return c
}

// The TCP connect job takes its own copy of the context's selected IDs.
// Keep the borrowed slice inside this package.
func (c *ClientContext) SelectAllTrustAnchorIDs() []byte {
	return bytes.Clone(c.selectAllTrustAnchorIDs())
}

func (c *ClientContext) getEchMode(hostname string) base.EchMode {
	if c.sslConfigService != nil {
		return c.sslConfigService.getEchMode(hostname)
	}
	return base.EchOpportunistic
}

func (c *ClientContext) IsEchEnabled(hostname string) bool {
	return c.getEchMode(hostname) != base.EchDisabled
}
