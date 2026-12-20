// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"context"
	"strings"
	"sync"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

type quicProxySocketState uint8

const (
	quicDisconnected quicProxySocketState = iota
	quicGenerateAuthToken
	quicGenerateAuthTokenComplete
	quicCalculateHeaders
	quicCalculateHeadersComplete
	quicSendRequest
	quicSendRequestComplete
	quicReadReply
	quicReadReplyComplete
	quicProcessResponseHeaders
	quicProcessResponseHeadersComplete
	quicProcessResponseCode
	quicConnectComplete
)

type quicProxyClientSocket struct {
	spdy.Stream
	mu                   sync.Mutex // Fast Open response, connection queries and Close
	nextState            quicProxySocketState
	stream               spdy.QUICClientStream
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

func newQuicProxyClientSocket(stream spdy.QUICClientStream, chain base.ProxyChain, chainIndex int, endpoint base.HostPortPair, auth *authController, delegate ProxyDelegate) *quicProxyClientSocket {
	s := &quicProxyClientSocket{
		Stream:          stream,
		stream:          stream,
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

func (s *quicProxyClientSocket) connect(ctx context.Context) error {
	if !s.stream.IsOpen() {
		return base.ERR_CONNECTION_CLOSED
	}
	s.nextState = quicGenerateAuthToken
	rv := s.doLoop(ctx, nil)
	if rv == base.ERR_IO_PENDING {
		return waitForStreamHeaders(ctx, s.stream, s.onReadResponseHeadersComplete)
	}
	if rv == nil && s.readHeadersPending == optionalTrue {
		s.Stream = newFastOpenConn(s.stream, s.onReadResponseHeadersComplete)
	}
	return rv
}

func (s *quicProxyClientSocket) Close() error {
	s.mu.Lock()
	s.nextState = quicDisconnected
	s.mu.Unlock()
	return s.Stream.Close()
}

func (s *quicProxyClientSocket) IsConnected() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nextState == quicConnectComplete && s.stream.IsOpen()
}

func (s *quicProxyClientSocket) IsConnectedAndIdle() bool {
	return s.IsConnected() && !s.stream.HasBytesToRead()
}

func (s *quicProxyClientSocket) onIOComplete(ctx context.Context, result error) error {
	rv := s.doLoop(ctx, result)
	if rv != base.ERR_IO_PENDING && s.useFastOpen && s.readHeadersPending == optionalFalse {
		if rv != nil {
			s.nextState = quicDisconnected
		}
	}
	return rv
}

func (s *quicProxyClientSocket) doLoop(ctx context.Context, lastIOResult error) error {
	rv := lastIOResult
	for {
		state := s.nextState
		s.nextState = quicDisconnected
		switch state {
		case quicGenerateAuthToken:
			rv = s.doGenerateAuthToken()
		case quicGenerateAuthTokenComplete:
			rv = s.doGenerateAuthTokenComplete(rv)
		case quicCalculateHeaders:
			rv = s.doCalculateHeaders()
		case quicCalculateHeadersComplete:
			rv = s.doCalculateHeadersComplete(rv)
			if rv != nil {
				// A missing preamble field or failed priority update must not
				// enter the next state with a partially built request.
				s.nextState = quicDisconnected
			}
		case quicSendRequest:
			rv = s.doSendRequest(ctx)
		case quicSendRequestComplete:
			rv = s.doSendRequestComplete(rv)
		case quicReadReply:
			rv = s.doReadReply()
		case quicReadReplyComplete:
			rv = s.doReadReplyComplete(rv)
		case quicProcessResponseHeaders:
			rv = s.doProcessResponseHeaders()
		case quicProcessResponseHeadersComplete:
			rv = s.doProcessResponseHeadersComplete(rv)
		case quicProcessResponseCode:
			rv = s.doProcessResponseCode()
		default:
			return base.ERR_FAILED
		}
		if rv == base.ERR_IO_PENDING || s.nextState == quicDisconnected || s.nextState == quicConnectComplete {
			return rv
		}
	}
}

func (s *quicProxyClientSocket) doGenerateAuthToken() error {
	s.nextState = quicGenerateAuthTokenComplete
	return s.auth.maybeGenerateAuthToken(&s.request)
}

func (s *quicProxyClientSocket) doGenerateAuthTokenComplete(result error) error {
	if result == nil {
		s.nextState = quicCalculateHeaders
	}
	return result
}

func (s *quicProxyClientSocket) doCalculateHeaders() error {
	s.nextState = quicCalculateHeadersComplete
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

func (s *quicProxyClientSocket) doCalculateHeadersComplete(result error) error {
	if result != nil {
		return result
	}

	s.nextState = quicSendRequest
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
			priority := spdy.Lowest
			if path == "/" || strings.HasSuffix(path, ".css") {
				priority = spdy.Highest
			} else if strings.HasSuffix(path, ".js") {
				priority = spdy.Low
			}
			// The stream handle converts RequestPriority to HTTP/3 urgency.
			if err := s.stream.SetPriority(priority); err != nil {
				return err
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

func (s *quicProxyClientSocket) doSendRequest(ctx context.Context) error {
	s.nextState = quicSendRequestComplete
	var requestLine string
	buildTunnelRequest(s.endpoint, s.authorizationHeaders, "", &requestLine, &s.request.extraHeaders)
	headers := new(common.HttpHeaderBlock)
	createSpdyHeadersFromHttpRequest(&s.request, s.request.extraHeaders, headers)
	if s.preambleIndex >= 0 {
		return s.stream.SendRequestHeaders(ctx, headers, true)
	}
	return s.stream.SendRequestHeaders(ctx, headers, false)
}

func (s *quicProxyClientSocket) doSendRequestComplete(result error) error {
	if result == nil {
		s.nextState = quicReadReply
	}
	return result
}

func (s *quicProxyClientSocket) doReadReply() error {
	s.nextState = quicReadReplyComplete
	headers, rv := s.stream.ReadInitialHeaders()
	if s.useFastOpen && rv == base.ERR_IO_PENDING {
		s.readHeadersPending = optionalTrue
		s.nextState = quicConnectComplete
		return nil
	}
	if rv == base.ERR_IO_PENDING {
		return base.ERR_IO_PENDING
	}
	if rv != nil {
		return rv
	}
	return s.processResponseHeaders(headers)
}

func (s *quicProxyClientSocket) doReadReplyComplete(result error) error {
	if result != nil {
		return result
	}
	if s.response.headers.Version < HTTP10 {
		return base.ERR_TUNNEL_CONNECTION_FAILED
	}
	s.nextState = quicProcessResponseHeaders
	return nil
}

func (s *quicProxyClientSocket) doProcessResponseHeaders() error {
	s.nextState = quicProcessResponseHeadersComplete
	if s.proxyDelegate != nil {
		if s.preambleIndex >= 0 {
			s.proxyDelegate.OnPreambleHeadersReceived(s.proxyChain, s.proxyChainIndex, s.preambleIndex, s.response.headers)
			return nil
		}
		return s.proxyDelegate.OnTunnelHeadersReceived(s.proxyChain, s.proxyChainIndex, s.response.headers)
	}
	return nil
}

func (s *quicProxyClientSocket) doProcessResponseHeadersComplete(result error) error {
	if result != nil {
		return result
	}
	s.nextState = quicProcessResponseCode
	return nil
}

func (s *quicProxyClientSocket) doProcessResponseCode() error {
	if s.preambleIndex >= 0 {
		s.nextState = quicConnectComplete
		return nil
	}
	switch s.response.headers.StatusCode {
	case 200:
		s.nextState = quicConnectComplete
		return nil
	case 407:
		s.nextState = quicConnectComplete
		sanitizeProxyAuth(&s.response)
		return handleProxyAuthChallenge(s.auth, &s.response)
	default:
		return base.ERR_TUNNEL_CONNECTION_FAILED
	}
}

func (s *quicProxyClientSocket) onReadResponseHeadersComplete(ctx context.Context, headers *common.HttpHeaderBlock, result error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.useFastOpen && s.readHeadersPending != optionalUnset {
		s.readHeadersPending = optionalFalse
		if s.nextState == quicDisconnected {
			return result
		}
		if s.nextState == quicConnectComplete {
			s.nextState = quicReadReplyComplete
		}
	}
	if result == nil {
		result = s.processResponseHeaders(headers)
	}
	if result != base.ERR_IO_PENDING {
		return s.onIOComplete(ctx, result)
	}
	return result
}

func (s *quicProxyClientSocket) processResponseHeaders(headers *common.HttpHeaderBlock) error {
	if spdyHeadersToHttpResponse(headers, &s.response) != nil {
		return base.ERR_QUIC_PROTOCOL_ERROR
	}
	return nil
}
