// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"io"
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

type endStreamState uint8

const (
	endStreamNone endStreamState = iota
	endStreamReceived
	endStreamSent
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

	readBufferQueue    spdy.ReadQueue
	userBuffer         []byte
	readCallback       func(int, error)
	writeCallback      func(int, error)
	writeBufferLen     int
	endStreamState     endStreamState
	readHeadersPending optionalBool
	useFastOpen        bool
	preambleIndex      int

	// Go socket lifetime and asynchronous host I/O.
	runner      interface{ PostTask(func()) bool }
	transport   base.StreamSocket // Address queries can outlive the stream.
	finCallback func(int, error)
	finComplete bool
	closed      bool
	err         error
}

func newSpdyProxyClientSocket(runner *chromium.SingleThreadTaskRunner, spdyStream spdy.ClientStream, chain base.ProxyChain, chainIndex int, endpoint base.HostPortPair, auth *authController, delegate ProxyDelegate) *spdyProxyClientSocket {
	s := &spdyProxyClientSocket{
		runner:          runner,
		transport:       spdyStream.Transport(),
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
		s.readCallback = func(_ int, rv error) { callback(rv) }
	}
	return rv
}

func (s *spdyProxyClientSocket) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	s.readBufferQueue.Clear()
	s.userBuffer = nil
	s.readCallback = nil
	s.writeBufferLen = 0
	s.writeCallback = nil
	s.finCallback = nil
	s.nextState = spdyDisconnected
	if s.spdyStream != nil {
		s.spdyStream.Cancel(base.ERR_ABORTED)
	}
	return nil
}

func (s *spdyProxyClientSocket) IsConnected() bool {
	return s.nextState == spdyOpen
}

func (s *spdyProxyClientSocket) IsConnectedAndIdle() bool {
	return s.IsConnected() && s.readBufferQueue.IsEmpty() && s.spdyStream.IsOpen()
}

func (s *spdyProxyClientSocket) ReadAsync(buf []byte, callback func(int, error)) (int, error) {
	n, rv := s.readIfReady(buf, callback)
	if rv == base.ERR_IO_PENDING {
		s.userBuffer = buf
	}
	return n, rv
}

func (s *spdyProxyClientSocket) readIfReady(buf []byte, callback func(int, error)) (int, error) {
	if s.nextState == spdyDisconnected {
		return 0, disconnectedError(s.err)
	}
	if s.nextState == spdyClosed && s.readBufferQueue.IsEmpty() {
		return 0, io.EOF
	}
	result := s.populateUserReadBuffer(buf)
	if s.closed {
		return 0, base.ERR_CONNECTION_CLOSED
	}
	if result == 0 {
		s.readCallback = callback
		return 0, base.ERR_IO_PENDING
	}
	return result, nil
}

func (s *spdyProxyClientSocket) cancelReadIfReady() {
	s.readCallback = nil
}

func (s *spdyProxyClientSocket) WriteAsync(buf []byte, callback func(int, error)) (int, error) {
	if s.nextState != spdyOpen {
		return 0, s.uploadError(disconnectedError(s.err))
	}
	if s.endStreamState == endStreamSent {
		return 0, s.uploadError(base.ERR_CONNECTION_CLOSED)
	}
	if s.spdyStream.IsLocallyClosed() {
		return 0, s.writeError()
	}
	if len(buf) == 0 {
		return 0, nil
	}
	s.spdyStream.SendData(buf, spdy.MoreDataToSend)
	s.writeCallback = callback
	s.writeBufferLen = len(buf)
	return 0, base.ERR_IO_PENDING
}

func (s *spdyProxyClientSocket) runWriteCallback(result int) {
	if callback := s.writeCallback; callback != nil {
		s.writeCallback = nil
		s.writeBufferLen = 0
		callback(result, nil)
	}
	if s.closed || s.spdyStream == nil {
		return
	}
	if s.endStreamState == endStreamReceived || s.finCallback != nil {
		s.runner.PostTask(s.maybeSendEndStream)
	}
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
			if callback := s.readCallback; callback != nil {
				s.readCallback = nil
				s.userBuffer = nil
				callback(0, rv)
			}
		}
		return
	}
	callback := s.readCallback
	s.readCallback = nil
	callback(0, rv)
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
				s.spdyStream.SetPriority(base.Highest)
			} else if strings.HasSuffix(path, ".js") {
				s.spdyStream.SetPriority(base.Low)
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
		return s.spdyStream.SendRequestHeaders(headers, spdy.NoMoreDataToSend)
	}
	return s.spdyStream.SendRequestHeaders(headers, spdy.MoreDataToSend)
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

func (s *spdyProxyClientSocket) OnDataReceived(buffer *spdy.Buffer) {
	if buffer != nil {
		s.readBufferQueue.Enqueue(buffer)
	} else if s.endStreamState == endStreamNone {
		s.endStreamState = endStreamReceived
		if s.spdyStream != nil {
			s.runner.PostTask(s.maybeSendEndStream)
		}
	}
	if callback := s.readCallback; callback != nil {
		// Let OnClose report a FIN already in flight before delivering
		// EOF to a relay that may immediately disconnect the socket.
		if s.readBufferQueue.IsEmpty() && s.spdyStream != nil && s.spdyStream.FinInFlight() {
			return
		}
		s.readCallback = nil
		if s.userBuffer != nil {
			n := s.populateUserReadBuffer(s.userBuffer)
			if s.closed {
				return
			}
			s.userBuffer = nil
			if n == 0 {
				callback(0, io.EOF)
			} else {
				callback(n, nil)
			}
		} else {
			callback(0, nil)
		}
	}
}

func (s *spdyProxyClientSocket) OnDataSent() {
	if s.endStreamState == endStreamSent {
		s.finComplete = true
		if callback := s.finCallback; callback != nil {
			s.finCallback = nil
			callback(0, nil)
		}
		return
	}
	// A host write can return the last payload byte together with an
	// error. Keep the byte count for OnClose until the task runs.
	rv := s.writeBufferLen
	// Unwind SpdyStream's write callback chain before resuming the relay.
	s.runner.PostTask(func() { s.runWriteCallback(rv) })
}

// SpdyProxyClientSocket::OnTrailers only emits a diagnostic.
func (*spdyProxyClientSocket) OnTrailers(*common.HttpHeaderBlock) {}

func (s *spdyProxyClientSocket) OnClose(status error) {
	stream := s.spdyStream
	s.spdyStream = nil
	if s.err == nil {
		s.err = status
	}
	connecting := s.nextState != spdyDisconnected && s.nextState < spdyOpen
	if s.nextState == spdyOpen {
		s.nextState = spdyClosed
	} else {
		s.nextState = spdyDisconnected
	}

	writeCallback := s.writeCallback
	s.writeCallback = nil
	written := s.writeBufferLen
	if pending := stream.PendingSendData(); pending != nil {
		written = pending.BytesConsumed()
	}
	s.writeBufferLen = 0

	// Deliver the local FIN result before a pending EOF can close the relay.
	if callback := s.finCallback; callback != nil {
		s.finCallback = nil
		callback(0, s.writeError())
	}
	if connecting {
		if status == nil {
			status = base.ERR_CONNECTION_CLOSED
		}
		callback := s.readCallback
		s.readCallback = nil
		callback(0, status)
	} else if s.readCallback != nil {
		s.OnDataReceived(nil)
	}
	if !s.closed && writeCallback != nil {
		writeCallback(written, s.uploadError(base.ERR_CONNECTION_CLOSED))
	}
}

func (s *spdyProxyClientSocket) populateUserReadBuffer(data []byte) int {
	return s.readBufferQueue.Dequeue(data)
}

func (s *spdyProxyClientSocket) maybeSendEndStream() {
	if s.endStreamState == endStreamSent {
		return
	}
	if s.spdyStream == nil || s.nextState != spdyOpen || s.spdyStream.IsLocallyClosed() {
		return
	}
	if s.writeCallback != nil || s.spdyStream.PendingSendData() != nil {
		return
	}
	s.spdyStream.SendData(nil, spdy.NoMoreDataToSend)
	s.endStreamState = endStreamSent
}
