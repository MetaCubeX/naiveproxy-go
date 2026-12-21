// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"net"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

type httpProxySocketState uint8

const (
	httpNone httpProxySocketState = iota
	httpGenerateAuthToken
	httpGenerateAuthTokenComplete
	httpCalculateHeaders
	httpCalculateHeadersComplete
	httpSendRequest
	httpSendRequestComplete
	httpReadHeaders
	httpReadHeadersComplete
	httpProcessResponseHeaders
	httpProcessResponseHeadersComplete
	httpProcessResponseCode
	_ // STATE_DRAIN_BODY, only used for interactive authentication
	_ // STATE_DRAIN_BODY_COMPLETE
	httpDone
)

type httpProxyClientSocket struct {
	nextState        httpProxySocketState
	request          requestInfo
	response         responseInfo
	parserBuf        *base.GrowableIOBuffer
	socket           socket.StreamSocket
	socketClosed     bool // Issue at most one host Close, keeping the socket for address queries.
	pendingReadErr   error
	httpStreamParser *streamParser

	userCallback         func(error)
	endpoint             base.HostPortPair
	auth                 *authController
	requestLine          string
	requestHeaders       RequestHeaders
	authorizationHeaders RequestHeaders
	proxyDelegateHeaders RequestHeaders
	proxyChain           base.ProxyChain
	proxyChainIndex      int
	proxyDelegate        ProxyDelegate
}

func newHTTPProxyClientSocket(socket socket.StreamSocket, endpoint base.HostPortPair, proxyChain base.ProxyChain, proxyChainIndex int, auth *authController, proxyDelegate ProxyDelegate) *httpProxyClientSocket {
	s := &httpProxyClientSocket{
		socket:          socket,
		endpoint:        endpoint,
		auth:            auth,
		proxyChain:      proxyChain,
		proxyChainIndex: proxyChainIndex,
		proxyDelegate:   proxyDelegate,
	}
	// endpoint has already been canonicalized by the caller.
	s.request.url = url.NewGURL("https://" + endpoint.ToString())
	s.request.method = "CONNECT"
	return s
}

func (s *httpProxyClientSocket) connect(callback func(error)) error {
	if s.nextState == httpDone {
		return nil
	}
	s.nextState = httpGenerateAuthToken
	rv := s.doLoop(nil)
	if rv == base.ERR_IO_PENDING {
		s.userCallback = callback
	}
	return rv
}

func (s *httpProxyClientSocket) onIOComplete(result error) {
	rv := s.doLoop(result)
	if rv != base.ERR_IO_PENDING {
		s.doCallback(rv)
	}
}

func (s *httpProxyClientSocket) doCallback(result error) {
	callback := s.userCallback
	s.userCallback = nil
	callback(result)
}

func (s *httpProxyClientSocket) Close() error {
	if !s.socketClosed {
		s.socketClosed = true
		_ = s.socket.Close()
	}
	s.nextState = httpNone
	s.userCallback = nil
	// Dropping the parser invalidates its weak I/O callback in Chromium.
	// A pending host write may still own the Go parser and its buffer.
	if p := s.httpStreamParser; p != nil {
		p.callback = nil
		s.httpStreamParser, s.parserBuf = nil, nil
	}
	return nil
}

func (s *httpProxyClientSocket) IsConnected() bool {
	return s.nextState == httpDone && s.socket.IsConnected()
}

func (s *httpProxyClientSocket) IsConnectedAndIdle() bool {
	return s.nextState == httpDone && s.pendingReadErr == nil && s.socket.IsConnectedAndIdle()
}

func (s *httpProxyClientSocket) LocalAddr() net.Addr  { return s.socket.LocalAddr() }
func (s *httpProxyClientSocket) RemoteAddr() net.Addr { return s.socket.RemoteAddr() }

func (s *httpProxyClientSocket) ReadAsync(buf []byte, done func(int, error)) (int, error) {
	if !s.checkDone() {
		return 0, base.ERR_TUNNEL_CONNECTION_FAILED
	}
	if len(buf) == 0 {
		return 0, nil
	}
	if err := s.pendingReadErr; err != nil {
		s.pendingReadErr = nil
		return 0, err
	}
	return s.socket.ReadAsync(buf, done)
}

func (s *httpProxyClientSocket) WriteAsync(buf []byte, done func(int, error)) (int, error) {
	if !s.checkDone() {
		return 0, base.ERR_TUNNEL_CONNECTION_FAILED
	}
	return s.socket.WriteAsync(buf, done)
}

func (s *httpProxyClientSocket) CloseWriteAsync(done func(int, error)) error {
	if !s.checkDone() {
		return base.ERR_TUNNEL_CONNECTION_FAILED
	}
	return s.socket.CloseWriteAsync(done)
}

func (s *httpProxyClientSocket) ObserveIdleTransport() {
	if idle, ok := s.socket.(interface{ ObserveIdleTransport() }); ok {
		idle.ObserveIdleTransport()
	}
}

func (s *httpProxyClientSocket) doLoop(lastIOResult error) error {
	rv := lastIOResult
	for {
		state := s.nextState
		s.nextState = httpNone
		switch state {
		case httpGenerateAuthToken:
			rv = s.doGenerateAuthToken()
		case httpGenerateAuthTokenComplete:
			rv = s.doGenerateAuthTokenComplete(rv)
		case httpCalculateHeaders:
			rv = s.doCalculateHeaders()
		case httpCalculateHeadersComplete:
			rv = s.doCalculateHeadersComplete(rv)
		case httpSendRequest:
			rv = s.doSendRequest()
		case httpSendRequestComplete:
			rv = s.doSendRequestComplete(rv)
		case httpReadHeaders:
			rv = s.doReadHeaders()
		case httpReadHeadersComplete:
			rv = s.doReadHeadersComplete(rv)
		case httpProcessResponseHeaders:
			rv = s.doProcessResponseHeaders()
		case httpProcessResponseHeadersComplete:
			rv = s.doProcessResponseHeadersComplete(rv)
		case httpProcessResponseCode:
			rv = s.doProcessResponseCode()
		default:
			return base.ERR_FAILED
		}
		if rv == base.ERR_IO_PENDING || s.nextState == httpNone || s.nextState == httpDone {
			return rv
		}
	}
}

func (s *httpProxyClientSocket) doGenerateAuthToken() error {
	s.nextState = httpGenerateAuthTokenComplete
	return s.auth.maybeGenerateAuthToken(&s.request)
}

func (s *httpProxyClientSocket) doGenerateAuthTokenComplete(result error) error {
	if result == nil {
		s.nextState = httpCalculateHeaders
	}
	return result
}

func (s *httpProxyClientSocket) doCalculateHeaders() error {
	if s.requestLine != "" {
		s.nextState = httpSendRequest
		return nil
	}
	s.nextState = httpCalculateHeadersComplete
	s.authorizationHeaders.Clear()
	s.proxyDelegateHeaders.Clear()
	if s.auth.haveAuth() {
		s.auth.addAuthorizationHeader(&s.authorizationHeaders)
	}
	if s.proxyDelegate != nil {
		var err error
		s.proxyDelegateHeaders, err = s.proxyDelegate.OnBeforeTunnelRequest(s.proxyChain, s.proxyChainIndex)
		return err
	}
	return nil
}

func (s *httpProxyClientSocket) doCalculateHeadersComplete(result error) error {
	if result != nil {
		return result
	}
	s.nextState = httpSendRequest
	return result
}

func (s *httpProxyClientSocket) doSendRequest() error {
	s.nextState = httpSendRequestComplete
	if s.requestLine == "" {
		var extraHeaders RequestHeaders
		extraHeaders.MergeFrom(s.authorizationHeaders)
		extraHeaders.MergeFrom(s.proxyDelegateHeaders)
		buildTunnelRequest(s.endpoint, extraHeaders, "", &s.requestLine, &s.requestHeaders)
	}
	s.parserBuf = new(base.GrowableIOBuffer)
	// No auth restart reuses a transport in the outbound client.
	s.httpStreamParser = newStreamParser(s.socket, false, s.request.url, s.request.method, s.parserBuf)
	return s.httpStreamParser.sendRequest(s.requestLine, s.requestHeaders, &s.response, s.onIOComplete)
}

func (s *httpProxyClientSocket) doSendRequestComplete(result error) error {
	if result != nil {
		return result
	}
	s.nextState = httpReadHeaders
	return nil
}

func (s *httpProxyClientSocket) doReadHeaders() error {
	s.nextState = httpReadHeadersComplete
	return s.httpStreamParser.readResponseHeaders(s.onIOComplete)
}

func (s *httpProxyClientSocket) doReadHeadersComplete(result error) error {
	if result != nil {
		return result
	}
	if s.response.headers.Version < HTTP10 {
		return base.ERR_TUNNEL_CONNECTION_FAILED
	}
	s.nextState = httpProcessResponseHeaders
	return nil
}

func (s *httpProxyClientSocket) doProcessResponseHeaders() error {
	s.nextState = httpProcessResponseHeadersComplete
	if s.proxyDelegate != nil {
		return s.proxyDelegate.OnTunnelHeadersReceived(s.proxyChain, s.proxyChainIndex, s.response.headers)
	}
	return nil
}

func (s *httpProxyClientSocket) doProcessResponseHeadersComplete(result error) error {
	if result != nil {
		return result
	}
	s.nextState = httpProcessResponseCode
	return nil
}

func (s *httpProxyClientSocket) doProcessResponseCode() error {
	switch s.response.headers.StatusCode {
	case 200:
		if s.httpStreamParser.isMoreDataBuffered() {
			return base.ERR_TUNNEL_CONNECTION_FAILED
		}
		s.nextState = httpDone
		// A Go Read can report a transport error with the final header
		// bytes. Deliver it on the next tunnel read, before reading ahead.
		s.pendingReadErr = s.httpStreamParser.pendingReadErr
		// The successful tunnel no longer needs the parser's header buffer.
		s.httpStreamParser, s.parserBuf = nil, nil
		return nil
	case 407:
		sanitizeProxyAuth(&s.response)
		return handleProxyAuthChallenge(s.auth, &s.response)
	default:
		return base.ERR_TUNNEL_CONNECTION_FAILED
	}
}

// CheckDone prevents the caller from reading a proxy-auth response body
// as tunnel data.
func (s *httpProxyClientSocket) checkDone() bool {
	if s.nextState != httpDone {
		return false
	}
	return true
}
