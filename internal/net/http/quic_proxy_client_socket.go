// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"io"
	"net"
	"strings"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/quic"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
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

// quicStreamHandle is the QuicChromiumClientStream::Handle used by
// QuicProxyClientSocket. A successful WriteStreamData accepts the whole body.
type quicStreamHandle interface {
	SetPriority(core.HttpStreamPriority)
	IsOpen() bool
	HasBytesToRead() bool
	WriteHeaders(*common.HttpHeaderBlock, bool) error
	ReadInitialHeaders(func(*common.HttpHeaderBlock, error)) (*common.HttpHeaderBlock, error)
	ReadBody([]byte, func(int, error)) (int, error)
	CancelReadBody()
	WriteStreamData([]byte, bool, func(error)) error
	CloseWrite() error
	Reset(core.RstStreamErrorCode)
	Close()
}

type quicProxyClientSocket struct {
	nextState            quicProxySocketState
	stream               quicStreamHandle
	session              *quic.SessionHandle
	request              requestInfo
	response             responseInfo
	authorizationHeaders RequestHeaders
	proxyDelegateHeaders RequestHeaders
	endpoint             base.HostPortPair
	auth                 *authController
	proxyChain           base.ProxyChain
	proxyChainIndex      int
	proxyDelegate        ProxyDelegate

	connectCallback             func(error)
	readCallback, writeCallback func(int, error)
	readBuf                     []byte
	writeBufLen                 int
	readHeadersPending          optionalBool
	err                         error
	closed                      bool
	useFastOpen                 bool
	preambleIndex               int
}

func newQuicProxyClientSocket(stream quicStreamHandle, session *quic.SessionHandle, chain base.ProxyChain, chainIndex int, endpoint base.HostPortPair, auth *authController, delegate ProxyDelegate) *quicProxyClientSocket {
	s := &quicProxyClientSocket{
		stream:          stream,
		session:         session,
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
	return s
}

func (s *quicProxyClientSocket) connect(callback func(error)) error {
	if !s.stream.IsOpen() {
		return base.ERR_CONNECTION_CLOSED
	}
	s.nextState = quicGenerateAuthToken
	rv := s.doLoop(nil)
	if rv == base.ERR_IO_PENDING {
		s.connectCallback = callback
	}
	return rv
}

func (s *quicProxyClientSocket) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	s.disconnect()
	s.stream.Close()
	s.session.Close()
	return nil
}

func (s *quicProxyClientSocket) disconnect() {
	s.connectCallback = nil
	s.readCallback = nil
	s.readBuf = nil
	s.writeCallback = nil
	s.writeBufLen = 0
	s.nextState = quicDisconnected
	s.stream.Reset(core.StreamCancelled)
}

func (s *quicProxyClientSocket) IsConnected() bool {
	return s.nextState == quicConnectComplete && s.stream.IsOpen()
}

func (s *quicProxyClientSocket) IsConnectedAndIdle() bool {
	return s.IsConnected() && !s.stream.HasBytesToRead()
}

func (s *quicProxyClientSocket) LocalAddr() net.Addr  { return s.session.LocalAddr() }
func (s *quicProxyClientSocket) RemoteAddr() net.Addr { return s.session.RemoteAddr() }

func (s *quicProxyClientSocket) ReadAsync(buf []byte, callback func(int, error)) (int, error) {
	if s.nextState == quicDisconnected {
		return 0, disconnectedError(s.err)
	}
	if !s.stream.IsOpen() {
		return 0, io.EOF
	}

	n, rv := s.stream.ReadBody(buf, s.onReadComplete)
	if rv == base.ERR_IO_PENDING {
		s.readCallback = callback
		s.readBuf = buf
	}
	return n, rv
}

func (s *quicProxyClientSocket) onReadComplete(n int, rv error) {
	if !s.stream.IsOpen() {
		n, rv = 0, io.EOF
	}
	if callback := s.readCallback; callback != nil {
		s.readBuf = nil
		s.readCallback = nil
		callback(n, rv)
	}
}

func (s *quicProxyClientSocket) WriteAsync(buf []byte, callback func(int, error)) (int, error) {
	if s.nextState != quicConnectComplete {
		return 0, disconnectedError(s.err)
	}

	rv := s.stream.WriteStreamData(buf, false, s.onWriteComplete)
	if rv == nil {
		return len(buf), nil
	}
	if rv == base.ERR_IO_PENDING {
		s.writeCallback = callback
		s.writeBufLen = len(buf)
	}
	return 0, rv
}

func (s *quicProxyClientSocket) onWriteComplete(rv error) {
	if callback := s.writeCallback; callback != nil {
		n := 0
		if rv == nil {
			n = s.writeBufLen
		}
		s.writeBufLen = 0
		s.writeCallback = nil
		callback(n, rv)
	}
}

func (s *quicProxyClientSocket) CloseWriteAsync(func(int, error)) error {
	if s.nextState != quicConnectComplete {
		return disconnectedError(s.err)
	}
	return s.stream.CloseWrite()
}

func (s *quicProxyClientSocket) onIOComplete(result error) {
	rv := s.doLoop(result)
	if rv == base.ERR_IO_PENDING {
		return
	}
	if s.useFastOpen && s.readHeadersPending == optionalFalse {
		if rv != nil {
			s.nextState = quicDisconnected
			s.err = rv
			if callback := s.readCallback; callback != nil {
				s.stream.CancelReadBody()
				s.readBuf = nil
				s.readCallback = nil
				callback(0, rv)
			}
		}
		return
	}
	callback := s.connectCallback
	s.connectCallback = nil
	callback(rv)
}

func (s *quicProxyClientSocket) doLoop(lastIOResult error) error {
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
			rv = s.doSendRequest()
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
			priority := base.Lowest
			if path == "/" || strings.HasSuffix(path, ".css") {
				priority = base.Highest
			} else if strings.HasSuffix(path, ".js") {
				priority = base.Low
			}
			urgency := quic.ConvertRequestPriorityToQuicPriority(priority)
			s.stream.SetPriority(core.HttpStreamPriority{Urgency: int32(urgency), Incremental: base.DefaultPriorityIncremental})
			s.request.url = s.request.url.Resolve(path)
			s.proxyDelegateHeaders.RemoveHeader("_path")
		} else {
			return base.ERR_INVALID_ARGUMENT
		}
	}
	s.request.extraHeaders.MergeFrom(s.proxyDelegateHeaders)
	return result
}

func (s *quicProxyClientSocket) doSendRequest() error {
	s.nextState = quicSendRequestComplete
	var requestLine string
	buildTunnelRequest(s.endpoint, s.authorizationHeaders, "", &requestLine, &s.request.extraHeaders)
	headers := new(common.HttpHeaderBlock)
	createSpdyHeadersFromHttpRequest(&s.request, s.request.extraHeaders, headers)
	if s.preambleIndex >= 0 {
		return s.stream.WriteHeaders(headers, true)
	}
	return s.stream.WriteHeaders(headers, false)
}

func (s *quicProxyClientSocket) doSendRequestComplete(result error) error {
	if result == nil {
		s.nextState = quicReadReply
	}
	return result
}

func (s *quicProxyClientSocket) doReadReply() error {
	s.nextState = quicReadReplyComplete
	headers, rv := s.stream.ReadInitialHeaders(s.onReadResponseHeadersComplete)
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

func (s *quicProxyClientSocket) onReadResponseHeadersComplete(headers *common.HttpHeaderBlock, result error) {
	if s.useFastOpen && s.readHeadersPending != optionalUnset {
		s.readHeadersPending = optionalFalse
		if s.nextState == quicDisconnected {
			return
		}
		if s.nextState == quicConnectComplete {
			s.nextState = quicReadReplyComplete
		}
	}
	if result == nil {
		result = s.processResponseHeaders(headers)
	}
	if result != base.ERR_IO_PENDING {
		s.onIOComplete(result)
	}
}

func (s *quicProxyClientSocket) processResponseHeaders(headers *common.HttpHeaderBlock) error {
	if spdyHeadersToHttpResponse(headers, &s.response) != nil {
		return base.ERR_QUIC_PROTOCOL_ERROR
	}
	return nil
}
