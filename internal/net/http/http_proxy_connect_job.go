// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_proxy_connect_job.cc in NaiveProxy v154.0.8037.49-5.

// Package http establishes proxy tunnels, negotiates authentication and reuses
// sessions.
package http

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http2"
	"github.com/metacubex/naiveproxy-go/internal/net/http3"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

const mobile = runtime.GOOS == "android" || runtime.GOOS == "ios"

// kHttpProxyConnectJobTunnelTimeout starts after the TCP/TLS connection
// or before requesting the QUIC session. It is unrelated to NaiveConfig's
// tunnel-timeout, which limits the lifetime of a network partition.
func httpProxyConnectJobTunnelTimeout() time.Duration {
	if mobile {
		return 10 * time.Second
	}
	return 30 * time.Second
}

func makeProxyURL(server base.ProxyServer) url.GURL {
	isHTTPS := server.IsHTTPS() || server.IsQUIC()
	scheme := "http://"
	if isHTTPS {
		scheme = "https://"
	}
	return url.NewGURL(scheme + server.HostPortPair().ToString())
}

// HttpProxySocketParams for a single CONNECT. The proxy address and
// TLS preferences belong to this job, including any retry.
type httpProxySocketParams struct {
	sslParams               socket.SSLSocketParams
	endpoint                base.HostPortPair
	proxyChain              base.ProxyChain
	proxyChainIndex         int
	networkAnonymizationKey base.NetworkAnonymizationKey
}

func newHTTPProxySocketParams(nestedParams socket.SSLSocketParams, endpoint base.HostPortPair, chain base.ProxyChain, index int, key base.NetworkAnonymizationKey) httpProxySocketParams {
	return httpProxySocketParams{
		sslParams:               nestedParams,
		endpoint:                endpoint,
		proxyChain:              chain,
		proxyChainIndex:         index,
		networkAnonymizationKey: key,
	}
}

func (p *httpProxySocketParams) proxyServer() base.ProxyServer {
	return p.proxyChain.GetProxyServer(p.proxyChainIndex)
}

type httpProxyConnectState uint8

const (
	jobBeginConnect httpProxyConnectState = iota
	jobTransportConnect
	jobTransportConnectComplete
	jobHTTPProxyConnect
	jobHTTPProxyConnectComplete
	jobSpdyProxyCreateStream
	jobSpdyProxyCreateStreamComplete
	jobQUICProxyCreateSession
	jobQUICProxyCreateStream
	jobQUICProxyCreateStreamComplete
	// A fixed proxy has no interactive auth callback.
	_ // STATE_RESTART_WITH_AUTH
	_ // STATE_RESTART_WITH_AUTH_COMPLETE
	jobNone
)

// A job owns one tunnel attempt. Blocking transport and stream methods
// resume on this goroutine at their corresponding Do*Complete steps.
type httpProxyConnectJob struct {
	socket.ConnectJob[proxyClientSocket]
	params             httpProxySocketParams
	nextState          httpProxyConnectState
	nestedSocket       net.Conn
	nestedSSLSocket    ssl.ClientSocket
	transportSocket    proxyClientSocket
	spdyStreamRequest  spdy.StreamRequest
	quicSessionRequest *http3.SessionRequest
	quicSession        *http3.SessionHandle
	httpAuthController *authController

	session  *NetworkSession
	state    *socket.ConnectState
	onQueued func()
}

func newHTTPProxyConnectJob(session *NetworkSession, params httpProxySocketParams, state *socket.ConnectState, onQueued func()) *httpProxyConnectJob {
	return &httpProxyConnectJob{
		params:             params,
		nextState:          jobNone,
		httpAuthController: newAuthController(AuthProxy, makeProxyURL(params.proxyServer()), params.networkAnonymizationKey, session.HTTPAuthCache, session.httpAuthHandlerFactory),
		session:            session,
		state:              state,
		onQueued:           onQueued,
	}
}

// No NetworkQualityEstimator is installed for a Naive proxy.
func alternateNestedConnectionTimeout() time.Duration {
	var defaultAlternateTimeout time.Duration
	if mobile {
		defaultAlternateTimeout = httpProxyConnectJobTunnelTimeout()
	}
	return defaultAlternateTimeout
}

func (j *httpProxyConnectJob) connectInternal() error {
	j.nextState = jobBeginConnect
	return j.doLoop(nil)
}

func (j *httpProxyConnectJob) getProxyServerScheme() base.ProxyScheme {
	return j.params.proxyServer().Scheme()
}

func (j *httpProxyConnectJob) doLoop(result error) error {
	rv := result
	for {
		state := j.nextState
		j.nextState = jobNone
		switch state {
		case jobBeginConnect:
			rv = j.doBeginConnect()
		case jobTransportConnect:
			rv = j.doTransportConnect()
		case jobTransportConnectComplete:
			rv = j.doTransportConnectComplete(rv)
		case jobHTTPProxyConnect:
			rv = j.doHTTPProxyConnect()
		case jobHTTPProxyConnectComplete:
			rv = j.doHTTPProxyConnectComplete(rv)
		case jobSpdyProxyCreateStream:
			// A new TLS socket keeps the nested Connect callback until
			// StartRequest stalls or SendRequestHeaders queues HEADERS.
			// Return it on synchronous failure too, including a bad ALPS.
			if c, ok := j.nestedSSLSocket.(*ssl.Conn); ok {
				j.onQueued = c.FinishProxyConnect
				defer c.FinishProxyConnect()
			}
			rv = j.doSpdyProxyCreateStream()
		case jobSpdyProxyCreateStreamComplete:
			rv = j.doSpdyProxyCreateStreamComplete(rv)
		case jobQUICProxyCreateSession:
			rv = j.doQUICProxyCreateSession()
		case jobQUICProxyCreateStream:
			rv = j.doQUICProxyCreateStream(rv)
		case jobQUICProxyCreateStreamComplete:
			rv = j.doQUICProxyCreateStreamComplete(rv)
		default:
			return base.ERR_FAILED
		}
		if rv == base.ERR_IO_PENDING || j.nextState == jobNone {
			return rv
		}
	}
}

func (j *httpProxyConnectJob) doBeginConnect() error {
	if err := j.Context.Err(); err != nil {
		return err
	}
	j.ResetTimer(alternateNestedConnectionTimeout())
	switch j.getProxyServerScheme() {
	case base.SchemeQUIC:
		j.nextState = jobQUICProxyCreateSession
		j.state.EstablishingProxyTunnel()
	case base.SchemeHTTP, base.SchemeHTTPS:
		j.nextState = jobTransportConnect
	default:
		return base.ERR_UNEXPECTED
	}
	return nil
}

func (j *httpProxyConnectJob) doTransportConnect() error {
	s := j.session
	scheme := j.getProxyServerScheme()
	if scheme == base.SchemeHTTP {
		if s.isClosed() {
			return net.ErrClosed
		}
	} else {
		request, err := s.lookupSpdySession(j.createSpdySessionKey())
		if err != nil {
			return err
		}
		if request != nil {
			j.spdyStreamRequest = request
			j.state.EstablishingProxyTunnel()
			j.nextState = jobSpdyProxyCreateStream
			return nil
		}
	}

	j.nextState = jobTransportConnectComplete
	j.notifyQueued()
	factory := s.ClientSocketFactory
	var rv error
	if scheme == base.SchemeHTTP {
		j.nestedSocket, rv = factory.ConnectTCP(j.Context, j.state)
	} else {
		j.nestedSSLSocket, rv = factory.ConnectSSL(j.Context, j.state, s.sslClientContext, j.params.sslParams)
	}
	return rv
}

// Only the first proxy hop is used. Retain the underlying error for
// errors.Is and errors.As in the host.
func (j *httpProxyConnectJob) doTransportConnectComplete(result error) error {
	if result != nil {
		if errors.Is(result, context.Canceled) || errors.Is(result, context.DeadlineExceeded) || errors.Is(result, net.ErrClosed) {
			return result
		}
		var reason base.NetError
		if errors.As(result, &reason) {
			if base.IsCertificateError(reason) {
				return fmt.Errorf("%w: %w", base.ERR_PROXY_CERTIFICATE_INVALID, result)
			}
			if reason == base.ERR_SSL_CLIENT_AUTH_CERT_NEEDED {
				return result
			}
		}
		return fmt.Errorf("%w: %w", base.ERR_PROXY_CONNECTION_FAILED, result)
	}

	if j.nestedSocket == nil && j.nestedSSLSocket == nil {
		return base.ERR_PROXY_CONNECTION_FAILED
	}
	nextProto := ""
	if j.nestedSSLSocket != nil {
		nextProto = j.nestedSSLSocket.NegotiatedProtocol()
	}
	j.state.EstablishingProxyTunnel()
	if nextProto == "h2" {
		j.nextState = jobSpdyProxyCreateStream
	} else {
		if j.nestedSSLSocket != nil {
			j.nestedSocket = j.nestedSSLSocket
			j.nestedSSLSocket = nil
		}
		if j.session.isClosed() {
			return net.ErrClosed
		}
		if err := j.Context.Err(); err != nil {
			return err
		}
		j.nextState = jobHTTPProxyConnect
	}
	return nil
}

func (j *httpProxyConnectJob) doHTTPProxyConnect() error {
	j.nextState = jobHTTPProxyConnectComplete
	j.ResetTimer(httpProxyConnectJobTunnelTimeout())
	j.notifyQueued()
	socket := newHTTPProxyClientSocket(j.nestedSocket, j.params.endpoint, j.params.proxyChain, j.params.proxyChainIndex, j.httpAuthController, j.session.ProxyDelegate)
	j.transportSocket = socket
	j.nestedSocket = nil
	rv := socket.connectContext(j.Context)
	if rv == nil {
		// An HTTP/1 CONNECT can finish in the nested callback without
		// yielding to any pending transport operation.
		if c, ok := socket.Conn.(*ssl.Conn); ok {
			c.FinishProxyConnect()
		}
	}
	return rv
}

func (j *httpProxyConnectJob) doHTTPProxyConnectComplete(result error) error {
	if errors.Is(result, base.ERR_PROXY_AUTH_REQUESTED) {
		return j.onAuthChallenge()
	}
	if errors.Is(result, base.ERR_HTTP_1_1_REQUIRED) {
		return base.ERR_PROXY_HTTP_1_1_REQUIRED
	}
	if errors.Is(result, base.ERR_BAD_SSL_CLIENT_AUTH_CERT) {
		return base.ERR_PROXY_CONNECTION_FAILED
	}
	if result == nil {
		j.SetSocket(j.transportSocket)
		j.transportSocket = nil
	}
	return result
}

func (j *httpProxyConnectJob) doSpdyProxyCreateStream() error {
	j.ResetTimer(httpProxyConnectJobTunnelTimeout())
	// A pool hit in DoTransportConnect already reserved this request.
	// After ALPN repeat the lookup before inserting a new session.
	if j.spdyStreamRequest == nil {
		key := j.createSpdySessionKey()
		s := j.session
		nestedSocket := j.nestedSSLSocket
		j.nestedSSLSocket = nil
		s.mu.Lock()
		err := j.Context.Err()
		if s.closed {
			err = net.ErrClosed
		} else if err == nil {
			spdySession := s.SpdySessionPool.FindAvailableSession(key)
			if spdySession == nil {
				spdySession, err = s.SpdySessionPool.CreateAvailableSessionFromSocket(key, nestedSocket)
				nestedSocket = nil
			}
			if err == nil {
				j.spdyStreamRequest = spdySession.NewStreamRequest()
			}
		}
		s.mu.Unlock()
		if nestedSocket != nil {
			_ = nestedSocket.Close()
		}
		if err != nil {
			return err
		}
	}
	j.nextState = jobSpdyProxyCreateStreamComplete
	return j.spdyStreamRequest.StartRequest(j.Context, spdy.DefaultPriority, j.onQueued)
}

func (j *httpProxyConnectJob) doSpdyProxyCreateStreamComplete(result error) error {
	if result != nil {
		if errors.Is(result, base.ERR_BAD_SSL_CLIENT_AUTH_CERT) {
			result = base.ERR_PROXY_CONNECTION_FAILED
		}
		j.spdyStreamRequest = nil
		return result
	}
	j.nextState = jobHTTPProxyConnectComplete
	stream := j.spdyStreamRequest.ReleaseStream()
	j.spdyStreamRequest = nil
	socket := newSpdyProxyClientSocket(stream, j.params.proxyChain, j.params.proxyChainIndex, j.params.endpoint, j.httpAuthController, j.session.ProxyDelegate)
	j.transportSocket = socket
	return socket.connect(j.Context)
}

func (j *httpProxyConnectJob) doQUICProxyCreateSession() error {
	j.ResetTimer(httpProxyConnectJobTunnelTimeout())
	j.nextState = jobQUICProxyCreateStream
	proxyServer := j.params.proxyServer().HostPortPair()
	j.quicSessionRequest = http3.NewSessionRequest(j.session.quicSessionPool)
	quicProxies := j.params.proxyChain.Prefix(j.params.proxyChainIndex)
	// The checking constructor receives HostPortPair::host(), including
	// bare IPv6, not the bracketed serialization used in the proxy URL.
	destination := url.CheckedHTTPSOrigin(proxyServer.Host, proxyServer.Port)
	return j.quicSessionRequest.Request(j.Context, destination, quicProxies, j.params.networkAnonymizationKey, url.NewGURL("https://"+proxyServer.ToString()), j.notifyQueued)
}

func (j *httpProxyConnectJob) doQUICProxyCreateStream(result error) error {
	if result != nil {
		j.quicSessionRequest = nil
		return result
	}
	j.nextState = jobQUICProxyCreateStreamComplete
	j.quicSession = j.quicSessionRequest.ReleaseSessionHandle()
	j.quicSessionRequest = nil
	if j.quicSession == nil {
		return base.ERR_CONNECTION_CLOSED
	}
	return j.quicSession.RequestStream(j.Context, j.onQueued)
}

func (j *httpProxyConnectJob) doQUICProxyCreateStreamComplete(result error) error {
	if result != nil {
		return result
	}
	j.nextState = jobHTTPProxyConnectComplete
	quicStream := j.quicSession.ReleaseStream()
	if err := quicStream.SetPriority(spdy.DefaultPriority); err != nil {
		_ = quicStream.Close()
		return err
	}
	socket := newQuicProxyClientSocket(quicStream, j.params.proxyChain, j.params.proxyChainIndex, j.params.endpoint, j.httpAuthController, j.session.ProxyDelegate)
	j.transportSocket = socket
	j.quicSession = nil
	return socket.connect(j.Context)
}

// TransportClientSocketPool::OnNeedsProxyAuth cannot bind a request
// without a ProxyAuthCallback. A fixed proxy completes with this error.
func (j *httpProxyConnectJob) onAuthChallenge() error {
	j.ResetTimer(0)
	return base.ERR_PROXY_AUTH_REQUESTED
}

func (j *httpProxyConnectJob) createSpdySessionKey() http2.SessionKey {
	sessionKeyProxyChain := j.params.proxyChain.Prefix(j.params.proxyChainIndex)
	return http2.SessionKey{
		HostPortPair:            j.params.proxyServer().HostPortPair(),
		ProxyChain:              sessionKeyProxyChain,
		NetworkAnonymizationKey: j.params.networkAnonymizationKey,
	}
}
