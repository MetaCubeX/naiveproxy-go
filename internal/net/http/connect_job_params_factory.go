// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/connect_job_params_factory.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

// Secure proxies use kHttpAll with renegotiation disabled. These shared
// defaults are read-only. A fallback replaces only this job's ALPN list.
func (s *NetworkSession) configureALPN(endpoint url.SchemeHostPort, networkAnonymizationKey base.NetworkAnonymizationKey, sslConfig *ssl.SocketConfig) {
	sslConfig.ALPNProtos = s.nextProtos
	sslConfig.ApplicationSettings = s.applicationSettings
	if s.httpServerProperties != nil {
		s.httpServerProperties.MaybeForceHTTP11(endpoint, networkAnonymizationKey, &sslConfig.ALPNProtos)
	}
}

func makeSSLSocketParams(hostAndPort base.HostPortPair, sslConfig ssl.SocketConfig, networkAnonymizationKey base.NetworkAnonymizationKey) *socket.SSLSocketParams {
	return &socket.SSLSocketParams{
		HostAndPort:             hostAndPort,
		SSLConfig:               sslConfig,
		NetworkAnonymizationKey: networkAnonymizationKey,
	}
}

// The single proxy is the final hop. Its network anonymization key is
// always the endpoint key, and all requests are tunnels.
func (s *NetworkSession) createProxyParams(hostPortPair base.HostPortPair, proxyChainIndex int, networkAnonymizationKey base.NetworkAnonymizationKey) httpProxySocketParams {
	proxyServer := s.Chain.GetProxyServer(proxyChainIndex)
	var proxyServerSSLConfig ssl.SocketConfig
	if proxyServer.IsSecureHTTPLike() {
		// Certificate fetches would themselves have to traverse this proxy.
		proxyServerSSLConfig.DisableCertVerificationNetworkFetches = true
		pair := proxyServer.HostPortPair()
		s.configureALPN(url.NewSchemeHostPort("https", pair.Host, pair.Port), networkAnonymizationKey, &proxyServerSSLConfig)
	}

	var params *socket.SSLSocketParams
	if proxyServer.IsQUIC() {
		return newHTTPProxySocketParams(nil, &proxyServerSSLConfig, hostPortPair, s.Chain, proxyChainIndex, networkAnonymizationKey)
	}
	if proxyServer.IsSecureHTTPLike() {
		params = makeSSLSocketParams(proxyServer.HostPortPair(), proxyServerSSLConfig, networkAnonymizationKey)
	}
	return newHTTPProxySocketParams(params, nil, hostPortPair, s.Chain, proxyChainIndex, networkAnonymizationKey)
}
