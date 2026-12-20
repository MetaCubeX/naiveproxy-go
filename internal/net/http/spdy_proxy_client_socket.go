// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"context"
	"io"
	"strings"
	"sync"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

type spdyProxySocketState uint8

const (
	spdyDisconnected spdyProxySocketState = iota
	spdyGenerateAuthToken
	spdyGenerateAuthTokenComplete
	spdyCalculateHeaders
	spdyCalculateHeadersComplete
	spdySendRequest
	spdySendRequestComplete
	spdyReadReplyComplete
	spdyProcessResponseHeaders
	spdyProcessResponseHeadersComplete
	spdyProcessResponseCode
	spdyOpen
	spdyClosed
)

type spdyProxyClientSocket struct {
	spdy.Stream
	mu                   sync.Mutex // Fast Open response, connection queries and Close
	nextState            spdyProxySocketState
	spdyStream           spdy.ClientStream
	request              requestInfo
	response             responseInfo
	authorizationHeaders RequestHeaders
	proxyDelegateHeaders RequestHeaders
	endpoint             base.HostPortPair
	auth                 *authController
	proxyChain           base.ProxyChain
	proxyChainIndex      int
	proxyDelegate        ProxyDelegate

	useFastOpen        bool
	readHeadersPending optionalBool
	preambleIndex      int
}

func newSpdyProxyClientSocket(spdyStream spdy.ClientStream, chain base.ProxyChain, chainIndex int, endpoint base.HostPortPair, auth *authController, delegate ProxyDelegate) *spdyProxyClientSocket {
	s := &spdyProxyClientSocket{
		Stream:          spdyStream,
		spdyStream:      spdyStream,
		endpoint:        endpoint,
		auth:            auth,
		proxyChain:      chain,
		proxyChainIndex: chainIndex,
		proxyDelegate:   delegate,
		preambleIndex:   -1,
	}
	s.request.method = "CONNECT"
	s.request.url = url.NewGURL("https://" + endpoint.ToString())
	if endpoint.Host == "preamble" {
		s.preambleIndex = int(endpoint.Port)
		if s.proxyChain.IsDirect() || s.proxyChainIndex != s.proxyChain.Length()-1 {
			panic("preamble request requires the last proxy")
		}
		proxyServer := s.proxyChain.GetProxyServer(s.proxyChainIndex)
		if !proxyServer.IsSecureHTTPLike() {
			panic("preamble request requires a secure HTTP proxy")
		}
		s.request.url = url.NewGURL("https://" + proxyServer.HostPortPair().ToString())
	}
	return s
}

func (s *spdyProxyClientSocket) connect(ctx context.Context) error {
	if s.nextState == spdyOpen {
		return nil
	}
	s.nextState = spdyGenerateAuthToken
	rv := s.doLoop(ctx, nil)
	if rv == base.ERR_IO_PENDING {
		return waitForStreamHeaders(ctx, s.spdyStream, s.onStreamResponse)
	}
	if rv == nil && s.readHeadersPending == optionalTrue {
		s.Stream = newFastOpenConn(s.spdyStream, s.onStreamResponse)
	}
	return rv
}

func (s *spdyProxyClientSocket) Close() error {
	s.mu.Lock()
	s.nextState = spdyDisconnected
	s.mu.Unlock()
	return s.Stream.Close()
}

func (s *spdyProxyClientSocket) IsConnected() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	// OnClose after HEADERS is delivered to the HTTP/2 delegate.
	// Its stream is then CLOSED even if buffered bytes remain.
	return s.nextState == spdyOpen && !s.spdyStream.IsClosed()
}

func (s *spdyProxyClientSocket) IsConnectedAndIdle() bool {
	return s.IsConnected() && s.spdyStream.ReadBufferEmpty() && s.spdyStream.IsOpen()
}

func (s *spdyProxyClientSocket) onIOComplete(ctx context.Context, result error) error {
	rv := s.doLoop(ctx, result)
	if rv != base.ERR_IO_PENDING && s.useFastOpen && s.readHeadersPending == optionalFalse {
		if rv != nil {
			s.nextState = spdyDisconnected
		}
	}
	return rv
}

func (s *spdyProxyClientSocket) doLoop(ctx context.Context, lastIOResult error) error {
	rv := lastIOResult
	for {
		state := s.nextState
		s.nextState = spdyDisconnected
		switch state {
		case spdyGenerateAuthToken:
			rv = s.doGenerateAuthToken()
		case spdyGenerateAuthTokenComplete:
			rv = s.doGenerateAuthTokenComplete(rv)
		case spdyCalculateHeaders:
			rv = s.doCalculateHeaders()
		case spdyCalculateHeadersComplete:
			rv = s.doCalculateHeadersComplete(rv)
			if rv != nil {
				// A missing preamble field or failed priority update must not
				// enter the next state with a partially built request.
				s.nextState = spdyDisconnected
			}
		case spdySendRequest:
			rv = s.doSendRequest(ctx)
		case spdySendRequestComplete:
			rv = s.doSendRequestComplete(rv)
		case spdyReadReplyComplete:
			rv = s.doReadReplyComplete(rv)
		case spdyProcessResponseHeaders:
			rv = s.doProcessResponseHeaders()
		case spdyProcessResponseHeadersComplete:
			rv = s.doProcessResponseHeadersComplete(rv)
		case spdyProcessResponseCode:
			rv = s.doProcessResponseCode()
		default:
			return base.ERR_FAILED
		}
		if rv == base.ERR_IO_PENDING || s.nextState == spdyDisconnected || s.nextState == spdyOpen {
			return rv
		}
	}
}

func (s *spdyProxyClientSocket) doGenerateAuthToken() error {
	s.nextState = spdyGenerateAuthTokenComplete
	return s.auth.maybeGenerateAuthToken(&s.request)
}

func (s *spdyProxyClientSocket) doGenerateAuthTokenComplete(result error) error {
	if result == nil {
		s.nextState = spdyCalculateHeaders
	}
	return result
}

func (s *spdyProxyClientSocket) doCalculateHeaders() error {
	s.nextState = spdyCalculateHeadersComplete
	s.authorizationHeaders.Clear()
	s.proxyDelegateHeaders.Clear()
	if s.auth.haveAuth() {
		s.auth.addAuthorizationHeader(&s.authorizationHeaders)
	}
	if s.proxyDelegate != nil {
		if s.preambleIndex >= 0 {
			s.proxyDelegate.OnBeforePreambleRequest(s.proxyChain, s.proxyChainIndex, s.preambleIndex, &s.proxyDelegateHeaders)
			return nil
		}
		var err error
		s.proxyDelegateHeaders, err = s.proxyDelegate.OnBeforeTunnelRequest(s.proxyChain, s.proxyChainIndex)
		return err
	}
	return nil
}

func (s *spdyProxyClientSocket) doCalculateHeadersComplete(result error) error {
	if result != nil {
		return result
	}

	s.nextState = spdySendRequest
	if s.proxyDelegateHeaders.HasHeader("fastopen") {
		s.proxyDelegateHeaders.RemoveHeader("fastopen")
		s.useFastOpen = true
	}
	if s.preambleIndex >= 0 {
		s.authorizationHeaders.Clear()
		method, ok := s.proxyDelegateHeaders.getHeaderView("_method")
		if ok {
			s.request.method = method
			s.proxyDelegateHeaders.RemoveHeader("_method")
		} else {
			return base.ERR_INVALID_ARGUMENT
		}
		path, ok := s.proxyDelegateHeaders.getHeaderView("_path")
		if ok {
			if path == "/" || strings.HasSuffix(path, ".css") {
				if err := s.spdyStream.SetPriority(spdy.Highest); err != nil {
					return err
				}
			} else if strings.HasSuffix(path, ".js") {
				if err := s.spdyStream.SetPriority(spdy.Low); err != nil {
					return err
				}
			}
			s.request.url = s.request.url.Resolve(path)
			s.proxyDelegateHeaders.RemoveHeader("_path")
		} else {
			return base.ERR_INVALID_ARGUMENT
		}
	}
	s.request.extraHeaders.MergeFrom(s.proxyDelegateHeaders)
	return result
}

func (s *spdyProxyClientSocket) doSendRequest(ctx context.Context) error {
	s.nextState = spdySendRequestComplete
	var requestLine string
	buildTunnelRequest(s.endpoint, s.authorizationHeaders, "", &requestLine, &s.request.extraHeaders)
	headers := new(common.HttpHeaderBlock)
	createSpdyHeadersFromHttpRequest(&s.request, s.request.extraHeaders, headers)
	if s.preambleIndex >= 0 {
		return s.spdyStream.SendRequestHeaders(ctx, headers, true)
	}
	return s.spdyStream.SendRequestHeaders(ctx, headers, false)
}

func (s *spdyProxyClientSocket) doSendRequestComplete(result error) error {
	if result != nil {
		return result
	}
	if s.useFastOpen {
		s.readHeadersPending = optionalTrue
		s.nextState = spdyOpen
		return nil
	}
	s.nextState = spdyReadReplyComplete
	return base.ERR_IO_PENDING
}

func (s *spdyProxyClientSocket) doReadReplyComplete(result error) error {
	if result != nil {
		return result
	}
	if s.response.headers.Version < HTTP10 {
		return base.ERR_TUNNEL_CONNECTION_FAILED
	}
	s.nextState = spdyProcessResponseHeaders
	return nil
}

func (s *spdyProxyClientSocket) doProcessResponseHeaders() error {
	s.nextState = spdyProcessResponseHeadersComplete
	if s.proxyDelegate != nil {
		if s.preambleIndex >= 0 {
			s.proxyDelegate.OnPreambleHeadersReceived(s.proxyChain, s.proxyChainIndex, s.preambleIndex, s.response.headers)
			return nil
		}
		return s.proxyDelegate.OnTunnelHeadersReceived(s.proxyChain, s.proxyChainIndex, s.response.headers)
	}
	return nil
}

func (s *spdyProxyClientSocket) doProcessResponseHeadersComplete(result error) error {
	if result != nil {
		return result
	}
	s.nextState = spdyProcessResponseCode
	return nil
}

func (s *spdyProxyClientSocket) doProcessResponseCode() error {
	if s.preambleIndex >= 0 {
		s.nextState = spdyOpen
		return nil
	}
	switch s.response.headers.StatusCode {
	case 200:
		s.nextState = spdyOpen
		return nil
	case 407:
		s.nextState = spdyOpen
		sanitizeProxyAuth(&s.response)
		return handleProxyAuthChallenge(s.auth, &s.response)
	default:
		return base.ERR_TUNNEL_CONNECTION_FAILED
	}
}

func (s *spdyProxyClientSocket) onHeadersReceived(ctx context.Context, headers *common.HttpHeaderBlock) error {
	if s.useFastOpen && s.readHeadersPending != optionalUnset && s.nextState == spdyOpen {
		s.readHeadersPending = optionalFalse
		s.nextState = spdyReadReplyComplete
	}
	if s.nextState != spdyReadReplyComplete {
		return nil
	}
	rv := spdyHeadersToHttpResponse(headers, &s.response)
	return s.onIOComplete(ctx, rv)
}

// SpdyProxyClientSocket::OnClose. The stream delegate in net/http2
// handles buffered data and the pending write callback. Before HEADERS
// there is no body to drain, so OnDataReceived(nullptr) returns EOF.
func (s *spdyProxyClientSocket) onClose(status error) error {
	connecting := s.nextState != spdyDisconnected && s.nextState < spdyOpen
	if s.nextState == spdyOpen {
		s.nextState = spdyClosed
	} else {
		s.nextState = spdyDisconnected
	}
	if connecting {
		return status
	}
	return io.EOF
}
