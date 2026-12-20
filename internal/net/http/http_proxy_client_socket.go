// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"context"
	"net"
	"sync/atomic"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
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
	nextState httpProxySocketState
	request   requestInfo
	response  responseInfo
	parserBuf *base.GrowableIOBuffer
	net.Conn
	disconnected         atomic.Bool
	pendingReadErr       atomic.Pointer[error]
	httpStreamParser     *streamParser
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

func newHTTPProxyClientSocket(socket net.Conn, endpoint base.HostPortPair, proxyChain base.ProxyChain, proxyChainIndex int, auth *authController, proxyDelegate ProxyDelegate) *httpProxyClientSocket {
	s := &httpProxyClientSocket{
		Conn:            socket,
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

func (s *httpProxyClientSocket) connectContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	stop := WatchSocket(ctx, s)
	err := s.connect()
	stop()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

// The auth cache and delegate complete synchronously. Socket reads and
// writes resume at the corresponding completion state on this goroutine.
func (s *httpProxyClientSocket) connect() error {
	if s.nextState == httpDone {
		return nil
	}
	s.nextState = httpGenerateAuthToken
	return s.doLoop(nil)
}

func (s *httpProxyClientSocket) Close() error {
	if s.disconnected.Swap(true) {
		return nil
	}
	return s.Conn.Close()
}

func (s *httpProxyClientSocket) IsConnected() bool {
	if s.nextState != httpDone || s.disconnected.Load() {
		return false
	}
	connected, ok := s.Conn.(interface{ IsConnected() bool })
	return ok && connected.IsConnected()
}

func (s *httpProxyClientSocket) IsConnectedAndIdle() bool {
	if s.nextState != httpDone || s.disconnected.Load() {
		return false
	}
	if s.pendingReadErr.Load() != nil {
		return false
	}
	// A plain net.Conn cannot portably check unread data without consuming it.
	idle, ok := s.Conn.(interface{ IsConnectedAndIdle() bool })
	return ok && idle.IsConnectedAndIdle()
}

func (s *httpProxyClientSocket) Read(buf []byte) (int, error) {
	if !s.checkDone() {
		return 0, base.ERR_TUNNEL_CONNECTION_FAILED
	}
	if err := s.pendingReadErr.Load(); err != nil {
		if len(buf) == 0 {
			return 0, nil
		}
		if s.pendingReadErr.CompareAndSwap(err, nil) {
			return 0, *err
		}
	}
	return s.Conn.Read(buf)
}

func (s *httpProxyClientSocket) CloseWrite() error {
	if writer, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return writer.CloseWrite()
	}
	return base.ERR_NOT_IMPLEMENTED
}

func (s *httpProxyClientSocket) ObserveIdleTransport() {
	if idle, ok := s.Conn.(interface{ ObserveIdleTransport() }); ok {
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
	s.httpStreamParser = newStreamParser(s.Conn, false, s.request.url, s.request.method, s.parserBuf)
	return s.httpStreamParser.sendRequest(s.requestLine, s.requestHeaders, &s.response)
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
	return s.httpStreamParser.readResponseHeaders()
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
		if s.httpStreamParser.pendingReadErr != nil {
			err := s.httpStreamParser.pendingReadErr
			s.pendingReadErr.Store(&err)
		}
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
// as tunnel data. Close may run on another goroutine after the handoff.
func (s *httpProxyClientSocket) checkDone() bool {
	if s.nextState != httpDone || s.disconnected.Load() {
		return false
	}
	return true
}
