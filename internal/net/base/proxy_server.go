// Copyright 2010 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/proxy_server.{h,cc} in NaiveProxy v154.0.8037.49-5.

package base

import (
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

// ProxyScheme keeps Chromium's bit values. The outbound accepts only HTTP,
// HTTPS and QUIC proxies.
type ProxyScheme uint8

const (
	SchemeInvalid ProxyScheme = 1 << 0
	SchemeHTTP    ProxyScheme = 1 << 2
	SchemeHTTPS   ProxyScheme = 1 << 5
	SchemeQUIC    ProxyScheme = 1 << 6
)

type ProxyServer struct {
	scheme       ProxyScheme
	hostPortPair HostPortPair
}

func NewProxyServer(scheme ProxyScheme, pair HostPortPair) ProxyServer {
	server := ProxyServer{scheme: scheme, hostPortPair: pair}
	if server.scheme == SchemeInvalid {
		server.hostPortPair = HostPortPair{}
	}
	return server
}

func proxyServerFromSchemeHostAndPortString(scheme ProxyScheme, host, portStr string) ProxyServer {
	portNumber := url.ParsePort(portStr, url.Component{Len: len(portStr)})
	if portNumber == url.PortUnspecified {
		return proxyServerFromSchemeHostAndPort(scheme, host, nil)
	}
	if portNumber == url.PortInvalid {
		return ProxyServer{scheme: SchemeInvalid}
	}
	port := uint16(portNumber)
	return proxyServerFromSchemeHostAndPort(scheme, host, &port)
}

func proxyServerFromSchemeHostAndPort(scheme ProxyScheme, host string, port *uint16) ProxyServer {
	if host != "" {
		host = base.TrimWhitespaceASCII(host, base.TrimAll)
	}
	if host != "" && host[0] != '[' && strings.IndexByte(host, ':') >= 0 {
		host = "[" + host + "]"
	}
	var canonicalizedOutput url.CanonOutput
	var componentOutput url.Component
	if !url.CanonicalizeSpecialHost(host, url.Component{Len: len(host)}, &canonicalizedOutput, &componentOutput) {
		return ProxyServer{scheme: SchemeInvalid}
	}
	if componentOutput.IsEmpty() {
		return ProxyServer{scheme: SchemeInvalid}
	}
	canonicalizedHost := string(canonicalizedOutput)
	unbracketedHost := canonicalizedHost
	if canonicalizedHost[0] == '[' && canonicalizedHost[len(canonicalizedHost)-1] == ']' {
		unbracketedHost = canonicalizedHost[1 : len(canonicalizedHost)-1]
	}
	fixedPort := uint16(getDefaultPortForScheme(scheme))
	if port != nil {
		fixedPort = *port
	}
	return NewProxyServer(scheme, HostPortPair{Host: unbracketedHost, Port: fixedPort})
}

func (s ProxyServer) GetHost() string { return s.hostPortPair.HostForURL() }
func (s ProxyServer) GetPort() uint16 { return s.hostPortPair.Port }

func (s ProxyServer) IsValid() bool { return s.Scheme() != SchemeInvalid }
func (s ProxyServer) Scheme() ProxyScheme {
	// The Go zero value corresponds to the default invalid server.
	if s.scheme == 0 {
		return SchemeInvalid
	}
	return s.scheme
}
func (s ProxyServer) IsHTTP() bool  { return s.scheme == SchemeHTTP }
func (s ProxyServer) IsHTTPS() bool { return s.scheme == SchemeHTTPS }
func (s ProxyServer) IsQUIC() bool  { return s.scheme == SchemeQUIC }

func (s ProxyServer) IsSecureHTTPLike() bool { return s.IsHTTPS() || s.IsQUIC() }

func (s ProxyServer) HostPortPair() HostPortPair { return s.hostPortPair }

func getDefaultPortForScheme(scheme ProxyScheme) int {
	switch scheme {
	case SchemeHTTP:
		return 80
	case SchemeHTTPS, SchemeQUIC:
		return 443
	}
	return -1
}
