// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"github.com/metacubex/naiveproxy-go/internal/base"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
)

// The pool takes a proxy socket only after its CONNECT state machine
// succeeds. With Fast Open the socket continues processing headers.
type proxyClientSocket interface {
	socket.StreamSocket
	connect(func(error)) error
}

// ProxyDelegate receives the chain and the index of the proxy handling the
// request. Each returned header vector is owned by the caller.
type ProxyDelegate interface {
	OnBeforeTunnelRequest(chain netbase.ProxyChain, chainIndex int) (RequestHeaders, error)
	OnTunnelHeadersReceived(chain netbase.ProxyChain, chainIndex int, h *ResponseHeaders) error
	OnBeforePreambleRequest(chain netbase.ProxyChain, proxyIndex, preambleIndex int, header *RequestHeaders)
	OnPreambleHeadersReceived(chain netbase.ProxyChain, proxyIndex, preambleIndex int, h *ResponseHeaders)
}

func buildTunnelRequest(endpoint netbase.HostPortPair, extraHeaders RequestHeaders, userAgent string, requestLine *string, requestHeaders *RequestHeaders) {
	hostAndPort := endpoint.ToString()
	*requestLine = "CONNECT " + hostAndPort + " HTTP/1.1\r\n"
	requestHeaders.SetHeader("Host", hostAndPort)
	requestHeaders.SetHeader("Proxy-Connection", "keep-alive")
	if userAgent != "" {
		requestHeaders.SetHeader("User-Agent", userAgent)
	}
	requestHeaders.MergeFrom(extraHeaders)
}

func handleProxyAuthChallenge(auth *authController, response *responseInfo) error {
	rv := auth.handleAuthChallenge(response.headers, false, true)
	auth.takeAuthInfo(&response.authChallenge)
	if rv == nil {
		return netbase.ERR_PROXY_AUTH_REQUESTED
	}
	return rv
}

func sanitizeProxyAuth(response *responseInfo) {
	headersToKeep := [...]string{
		"connection", "proxy-connection", "keep-alive", "trailer", "transfer-encoding", "upgrade", "content-length", "proxy-authenticate",
	}
	var iter int
	var headersToRemove []string
	for {
		line, ok := response.headers.enumerateHeaderLines(&iter)
		if !ok {
			break
		}
		remove := true
		for _, header := range headersToKeep {
			if base.EqualsCaseInsensitiveASCII(header, line.Name) {
				remove = false
				break
			}
		}
		if remove {
			headersToRemove = append(headersToRemove, line.Name)
		}
	}
	response.headers.removeHeaders(headersToRemove)
}
