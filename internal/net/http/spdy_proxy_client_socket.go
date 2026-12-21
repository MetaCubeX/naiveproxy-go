// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"net"
	"strings"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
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

	connectCallback    func(error)
	readHeadersPending optionalBool
	err                error
	closed             bool
	useFastOpen        bool
	preambleIndex      int
}

func newSpdyProxyClientSocket(spdyStream spdy.ClientStream, chain base.ProxyChain, chainIndex int, endpoint base.HostPortPair, auth *authController, delegate ProxyDelegate) *spdyProxyClientSocket {
	s := &spdyProxyClientSocket{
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
		chromium.Check(!s.proxyChain.IsDirect(), "preamble request requires a proxy")
		chromium.Check(s.proxyChainIndex == s.proxyChain.Length()-1, "preamble request requires the last proxy")
		proxyServer := s.proxyChain.GetProxyServer(s.proxyChainIndex)
		chromium.Check(proxyServer.IsSecureHTTPLike(), "preamble request requires a secure HTTP proxy")
		s.request.url = url.NewGURL("https://" + proxyServer.HostPortPair().ToString())
	}
	spdyStream.SetDelegate(s)
	return s
}

func (s *spdyProxyClientSocket) connect(callback func(error)) error {
	if s.nextState == spdyOpen {
		return nil
	}
	s.nextState = spdyGenerateAuthToken
	rv := s.doLoop(nil)
	if rv == base.ERR_IO_PENDING {
		s.connectCallback = callback
	}
	return rv
}

func (s *spdyProxyClientSocket) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	s.connectCallback = nil
	s.nextState = spdyDisconnected
	return s.spdyStream.Close()
}

func (s *spdyProxyClientSocket) IsConnected() bool {
	// OnClose after HEADERS is delivered to the HTTP/2 delegate.
	// Its stream is then CLOSED even if buffered bytes remain.
	return s.nextState == spdyOpen && !s.spdyStream.IsClosed()
}

func (s *spdyProxyClientSocket) IsConnectedAndIdle() bool {
	return s.IsConnected() && s.spdyStream.ReadBufferEmpty() && s.spdyStream.IsOpen()
}

func (s *spdyProxyClientSocket) LocalAddr() net.Addr  { return s.spdyStream.LocalAddr() }
func (s *spdyProxyClientSocket) RemoteAddr() net.Addr { return s.spdyStream.RemoteAddr() }

// The DATA delegate owns the read queue and the single pending read, even
// while Fast Open is waiting for the CONNECT response.
func (s *spdyProxyClientSocket) ReadAsync(buf []byte, callback func(int, error)) (int, error) {
	if s.nextState == spdyDisconnected {
		return 0, disconnectedError(s.err)
	}
	return s.spdyStream.ReadAsync(buf, callback)
}

func (s *spdyProxyClientSocket) WriteAsync(buf []byte, callback func(int, error)) (int, error) {
	if s.nextState == spdyDisconnected {
		return 0, disconnectedError(s.err)
	}
	return s.spdyStream.WriteAsync(buf, callback)
}

func (s *spdyProxyClientSocket) CloseWriteAsync(callback func(int, error)) error {
	if s.nextState == spdyDisconnected {
		return disconnectedError(s.err)
	}
	return s.spdyStream.CloseWriteAsync(callback)
}

func (s *spdyProxyClientSocket) onIOComplete(result error) {
	rv := s.doLoop(result)
	if rv == base.ERR_IO_PENDING {
		return
	}
	if s.useFastOpen && s.readHeadersPending == optionalFalse {
		if rv != nil {
			s.nextState = spdyDisconnected
			s.err = rv
			s.spdyStream.FailPendingRead(rv)
		}
		return
	}
	callback := s.connectCallback
	s.connectCallback = nil
	callback(rv)
}

func (s *spdyProxyClientSocket) doLoop(lastIOResult error) error {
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
			rv = s.doSendRequest()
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

func (s *spdyProxyClientSocket) doSendRequest() error {
	s.nextState = spdySendRequestComplete
	var requestLine string
	buildTunnelRequest(s.endpoint, s.authorizationHeaders, "", &requestLine, &s.request.extraHeaders)
	headers := new(common.HttpHeaderBlock)
	createSpdyHeadersFromHttpRequest(&s.request, s.request.extraHeaders, headers)
	if s.preambleIndex >= 0 {
		return s.spdyStream.SendRequestHeaders(headers, true)
	}
	return s.spdyStream.SendRequestHeaders(headers, false)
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

func (s *spdyProxyClientSocket) OnHeadersSent() {
	s.onIOComplete(nil)
}

func (s *spdyProxyClientSocket) OnHeadersReceived(headers *common.HttpHeaderBlock) {
	if s.useFastOpen && s.readHeadersPending != optionalUnset && s.nextState == spdyOpen {
		s.readHeadersPending = optionalFalse
		s.nextState = spdyReadReplyComplete
	}
	if s.nextState != spdyReadReplyComplete {
		return
	}
	rv := spdyHeadersToHttpResponse(headers, &s.response)
	s.onIOComplete(rv)
}

// The stream delegate in net/http2 drains buffered DATA and completes
// outstanding writes. Before the reply a pending Fast Open read sees EOF.
func (s *spdyProxyClientSocket) OnClose(status error) {
	connecting := s.nextState != spdyDisconnected && s.nextState < spdyOpen
	if s.nextState == spdyOpen {
		s.nextState = spdyClosed
	} else {
		s.nextState = spdyDisconnected
	}
	if connecting {
		callback := s.connectCallback
		s.connectCallback = nil
		callback(status)
	}
}
