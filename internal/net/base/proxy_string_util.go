// Copyright 2021 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/proxy_string_util.cc in NaiveProxy v154.0.8037.49-5.

package base

import (
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http/httputil"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func ProxyURIToProxyServer(uri string, defaultScheme ProxyScheme) ProxyServer {
	scheme := defaultScheme
	uri = httputil.TrimLWS(uri)
	colon := strings.IndexByte(uri, ':')
	if colon >= 0 && len(uri)-colon >= 3 && uri[colon+1] == '/' && uri[colon+2] == '/' {
		scheme = getSchemeFromURIScheme(uri[:colon])
		uri = uri[colon+3:]
	}
	return ProxySchemeHostAndPortToProxyServer(scheme, uri)
}

func ProxySchemeHostAndPortToProxyServer(scheme ProxyScheme, hostAndPort string) ProxyServer {
	hostAndPort = httputil.TrimLWS(hostAndPort)
	if scheme == SchemeInvalid {
		return ProxyServer{scheme: SchemeInvalid}
	}
	var usernameComponent, passwordComponent, hostnameComponent, portComponent url.Component
	url.ParseAuthority(hostAndPort, url.Component{Len: len(hostAndPort)}, url.SpecialURL, &usernameComponent, &passwordComponent, &hostnameComponent, &portComponent)
	if usernameComponent.IsValid() || passwordComponent.IsValid() || hostnameComponent.IsEmpty() {
		return ProxyServer{scheme: SchemeInvalid}
	}
	hostname := hostnameComponent.AsViewOn(hostAndPort)
	if portComponent.IsValid() && portComponent.IsEmpty() {
		return ProxyServer{scheme: SchemeInvalid}
	}
	port := ""
	if portComponent.IsNonempty() {
		port = portComponent.AsViewOn(hostAndPort)
	}
	return proxyServerFromSchemeHostAndPortString(scheme, hostname, port)
}

// Naive's MyProxyUriToProxyServer handles QUIC before Chromium's
// ENABLE_QUIC_PROXY_SUPPORT check. SOCKS is outside this outbound.
func getSchemeFromURIScheme(scheme string) ProxyScheme {
	if base.EqualsCaseInsensitiveASCII(scheme, "http") {
		return SchemeHTTP
	}
	if base.EqualsCaseInsensitiveASCII(scheme, "https") {
		return SchemeHTTPS
	}
	return SchemeInvalid
}
