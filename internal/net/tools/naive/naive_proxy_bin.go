// Copyright 2018 The Chromium Authors. All rights reserved.
// Copyright 2018 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/tools/naive/naive_proxy_bin.cc in NaiveProxy v154.0.8037.49-5.

package naive

import (
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http"
	"github.com/metacubex/naiveproxy-go/internal/net/quic"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

const (
	defaultMaxSocketsPerPool  = 256
	defaultMaxSocketsPerGroup = 255
	expectedMaxUsers          = 8
)

// The standalone client sets these before building its request context.
func normalSocketPoolLimits() socket.PoolLimits {
	return socket.PoolLimits{
		SocketSoftCapPerPool:    defaultMaxSocketsPerPool * expectedMaxUsers,
		MaxSocketsPerProxyChain: defaultMaxSocketsPerPool * expectedMaxUsers,
		MaxSocketsPerGroup:      defaultMaxSocketsPerGroup * expectedMaxUsers,
		UsedIdleSocketTimeout:   60 * time.Second,
	}
}

// Each proxy has one URLRequestContext. The delegate, HTTP auth cache
// and socket pool survive rotation of transient network keys.
type urlRequestContext struct {
	delegate *proxyDelegate
	session  *http.NetworkSession
}

func buildURLRequestContext(config Config, limits socket.PoolLimits, context http.NetworkSessionContext) urlRequestContext {
	// WINDOW_UPDATE is sent after half the window is unacknowledged.
	// Override the HTTP/2 defaults for high bandwidth-delay products.
	const maxBandwidthMBps = 125
	const typicalRTTSecond = 0.256
	const maxBDPMB = int(maxBandwidthMBps * typicalRTTSecond)
	const typicalWindow = maxBDPMB * 2 * 1024 * 1024
	params := http.NewNetworkSessionParams()
	params.SpdySessionMaxRecvWindowSize = typicalWindow * 2
	params.HTTP2Settings[decoder.InitialWindowSize] = uint32(typicalWindow)
	params.SocketPoolLimits = limits

	if !config.ProxyChain.IsValid() {
		context.Chain = base.DirectProxyChain()
	} else {
		context.Chain = config.ProxyChain
	}

	// The host supplies the resolver and validates its root set before
	// starting the network sequence.
	delegate := newProxyDelegate(config.extraHeaders, []paddingType{paddingVariant1, paddingNone})
	context.ProxyDelegate = delegate
	if context.SSLConfigService == nil {
		context.SSLConfigService = ssl.NewNaiveConfigService()
	}

	quicParams := quic.NewParams()
	quicParams.AdditionalProxyPacketLength = 0
	quicParams.OriginsToForceQUICOn = config.proxyConfig.originsToForceQUICOn
	context.QuicParams = quicParams

	session := http.NewNetworkSession(params, context)

	for k, v := range config.proxyConfig.authStore {
		authCache := session.HTTPAuthCache
		authCache.Add(k, http.AuthProxy, "", http.AuthSchemeBasic, base.NetworkAnonymizationKey{}, "Basic", v, "/")
	}
	return urlRequestContext{delegate: delegate, session: session}
}

// NewProxy builds the request context and network session for a single client.
func NewProxy(config Config, sessionContext http.NetworkSessionContext) *Proxy {
	ioTaskExecutor := chromium.NewSingleThreadTaskExecutor()
	limits := normalSocketPoolLimits()
	sessionContext.Runner = ioTaskExecutor.TaskRunner()
	context := buildURLRequestContext(config, limits, sessionContext)
	proxy := newNaiveProxy(config, context)
	go ioTaskExecutor.Run()
	return proxy
}
