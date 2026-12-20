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
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
)

const (
	defaultMaxSocketsPerPool  = 256
	defaultMaxSocketsPerGroup = 255
	expectedMaxUsers          = 8
	maxSocketsPerGroup        = defaultMaxSocketsPerGroup * expectedMaxUsers
	maxSocketsPerProxy        = defaultMaxSocketsPerPool * expectedMaxUsers
)

// The standalone client sets these before building its request context.
func normalSocketPoolLimits() socket.PoolLimits {
	return socket.PoolLimits{
		SocketSoftCapPerPool:    defaultMaxSocketsPerPool * expectedMaxUsers,
		MaxSocketsPerProxyChain: maxSocketsPerProxy,
		MaxSocketsPerGroup:      maxSocketsPerGroup,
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
	chain := config.ProxyChain
	if !chain.IsValid() {
		chain = base.DirectProxyChain()
	}
	delegate := newProxyDelegate(config.extraHeaders, []paddingType{paddingVariant1, paddingNone})
	context.Chain = chain
	context.ProxyDelegate = delegate
	if context.SSLConfigService == nil {
		context.SSLConfigService = ssl.NewNaiveConfigService()
	}
	context.OriginsToForceQUICOn = config.proxyConfig.originsToForceQUICOn
	session := http.NewNetworkSession(limits, context)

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
