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
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

const mobile = runtime.GOOS == "android" || runtime.GOOS == "ios"

const h2QUICTunnelPriority = spdy.DefaultPriority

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

// A job owns one tunnel attempt. Every callback reenters DoLoop on the
// same network sequence, at its corresponding Do*Complete step.
type httpProxyConnectJob struct {
	socket.ConnectJob[proxyClientSocket]
	params             httpProxySocketParams
	nextState          httpProxyConnectState
	nestedSocket       base.StreamSocket
	transportSocket    proxyClientSocket
	spdyStreamRequest  spdy.StreamRequest
	quicSessionRequest *http3.SessionRequest
	quicSession        *http3.SessionHandle
	httpAuthController *authController

	session      *NetworkSession
	state        *socket.ConnectState
	stopWatching func()
}

func newHTTPProxyConnectJob(session *NetworkSession, params httpProxySocketParams, state *socket.ConnectState) *httpProxyConnectJob {
	return &httpProxyConnectJob{
		ConnectJob:         socket.ConnectJob[proxyClientSocket]{Runner: session.Runner},
		params:             params,
		nextState:          jobNone,
		httpAuthController: newAuthController(AuthProxy, makeProxyURL(params.proxyServer()), params.networkAnonymizationKey, session.HTTPAuthCache, session.httpAuthHandlerFactory),
		session:            session,
		state:              state,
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

func (j *httpProxyConnectJob) onConnectJobComplete(result error) {
	// A host transport can finish after the outer job timed out.
	if j.Delegate == nil {
		j.takeResult(base.ERR_ABORTED)
		return
	}
	j.onIOComplete(result)
}

func (j *httpProxyConnectJob) connectInternal() error {
	j.nextState = jobBeginConnect
	return j.doLoop(nil)
}

func (j *httpProxyConnectJob) getProxyServerScheme() base.ProxyScheme {
	return j.params.proxyServer().Scheme()
}

func (j *httpProxyConnectJob) onIOComplete(result error) {
	rv := j.doLoop(result)
	if rv != base.ERR_IO_PENDING {
		j.NotifyDelegateOfCompletion(rv)
	}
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
	if s.closed {
		return net.ErrClosed
	}
	if scheme == base.SchemeHTTP {
		j.nextState = jobTransportConnectComplete
		conn, rv := s.ClientSocketFactory.ConnectTCP(j.Context, j.state, s.Runner, j.onTCPConnectComplete)
		j.setTransportSocket(conn)
		return rv
	}

	if s.SpdySessionPool.FindAvailableSession(j.createSpdySessionKey()) != nil {
		j.state.EstablishingProxyTunnel()
		j.nextState = jobSpdyProxyCreateStream
		return nil
	}

	j.nextState = jobTransportConnectComplete
	var rv error
	j.nestedSocket, rv = s.ClientSocketFactory.ConnectSSL(j.Context, j.state, s.sslClientContext, j.params.sslParams, j.onSSLConnectComplete)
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
		if errors.As(result, &reason) && base.IsCertificateError(reason) {
			return fmt.Errorf("%w: %w", base.ERR_PROXY_CERTIFICATE_INVALID, result)
		}
		if reason == base.ERR_SSL_CLIENT_AUTH_CERT_NEEDED {
			return result
		}
		return fmt.Errorf("%w: %w", base.ERR_PROXY_CONNECTION_FAILED, result)
	}

	if j.nestedSocket == nil {
		return base.ERR_PROXY_CONNECTION_FAILED
	}
	nextProto := ""
	if tls, ok := j.nestedSocket.(ssl.ClientSocket); ok {
		nextProto = tls.NegotiatedProtocol()
	}
	j.state.EstablishingProxyTunnel()
	if nextProto == "h2" {
		j.nextState = jobSpdyProxyCreateStream
	} else {
		j.nextState = jobHTTPProxyConnect
	}
	return result
}

func (j *httpProxyConnectJob) doHTTPProxyConnect() error {
	if j.session.closed {
		return net.ErrClosed
	}
	if err := j.Context.Err(); err != nil {
		return err
	}
	j.nextState = jobHTTPProxyConnectComplete
	j.resetTunnelTimer()
	socket := newHTTPProxyClientSocket(j.nestedSocket, j.params.endpoint, j.params.proxyChain, j.params.proxyChainIndex, j.httpAuthController, j.session.ProxyDelegate)
	j.transportSocket = socket
	j.nestedSocket = nil
	return socket.connect(j.onIOComplete)
}

func (j *httpProxyConnectJob) doHTTPProxyConnectComplete(result error) error {
	if errors.Is(result, base.ERR_PROXY_AUTH_REQUESTED) {
		// Auth challenges are always delivered after this stack unwinds.
		if !j.Runner.PostTask(j.onAuthChallenge) {
			return net.ErrClosed
		}
		return base.ERR_IO_PENDING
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
	j.resetTunnelTimer()

	s := j.session
	if s.closed {
		return net.ErrClosed
	}
	if err := j.Context.Err(); err != nil {
		return err
	}
	key := j.createSpdySessionKey()
	spdySession := s.SpdySessionPool.FindAvailableSession(key)
	// Another connection may have created the session during ALPN.
	if spdySession != nil {
		if j.nestedSocket != nil {
			_ = j.nestedSocket.Close()
			j.nestedSocket = nil
		}
	} else {
		tls, ok := j.nestedSocket.(ssl.ClientSocket)
		if !ok {
			return base.ERR_CONNECTION_CLOSED
		}
		var err error
		spdySession, err = s.SpdySessionPool.CreateAvailableSessionFromSocket(key, tls)
		j.nestedSocket = nil
		if err != nil {
			return err
		}
	}
	j.nextState = jobSpdyProxyCreateStreamComplete
	j.spdyStreamRequest = spdySession.NewStreamRequest()
	return j.spdyStreamRequest.StartRequest(j.Context, h2QUICTunnelPriority, j.onIOComplete)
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
	return socket.connect(j.onIOComplete)
}

func (j *httpProxyConnectJob) doQUICProxyCreateSession() error {
	j.resetTunnelTimer()
	j.nextState = jobQUICProxyCreateStream
	proxyServer := j.params.proxyServer().HostPortPair()
	j.quicSessionRequest = http3.NewSessionRequest(j.session.quicSessionPool)
	quicProxies := j.params.proxyChain.Prefix(j.params.proxyChainIndex)
	// The checking constructor receives HostPortPair::host(), including
	// bare IPv6, not the bracketed serialization used in the proxy URL.
	destination := url.CheckedHTTPSOrigin(proxyServer.Host, proxyServer.Port)
	return j.quicSessionRequest.Request(j.Context, destination, quicProxies, j.params.networkAnonymizationKey, url.NewGURL("https://"+proxyServer.ToString()), j.onIOComplete)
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
	return j.quicSession.RequestStream(j.Context, j.onIOComplete)
}

func (j *httpProxyConnectJob) doQUICProxyCreateStreamComplete(result error) error {
	if result != nil {
		return result
	}
	j.nextState = jobHTTPProxyConnectComplete
	quicStream := j.quicSession.ReleaseStream()
	urgency := h2QUICTunnelPriority.QuicPriority()
	if err := quicStream.SetPriority(core.HttpStreamPriority{Urgency: int32(urgency), Incremental: spdy.DefaultPriorityIncremental}); err != nil {
		_ = quicStream.Close()
		return err
	}
	socket := newQuicProxyClientSocket(quicStream, j.params.proxyChain, j.params.proxyChainIndex, j.params.endpoint, j.httpAuthController, j.session.ProxyDelegate)
	j.transportSocket = socket
	j.quicSession = nil
	return socket.connect(j.onIOComplete)
}

// TransportClientSocketPool::OnNeedsProxyAuth cannot bind a request
// without a ProxyAuthCallback. A fixed proxy completes with this error.
func (j *httpProxyConnectJob) onAuthChallenge() {
	if j.Delegate == nil {
		// Timeout or cancellation invalidated the posted challenge.
		return
	}
	j.ResetTimer(0)
	j.NotifyDelegateOfCompletion(base.ERR_PROXY_AUTH_REQUESTED)
}

func (j *httpProxyConnectJob) createSpdySessionKey() http2.SessionKey {
	sessionKeyProxyChain := j.params.proxyChain.Prefix(j.params.proxyChainIndex)
	return http2.SessionKey{
		HostPortPair:            j.params.proxyServer().HostPortPair(),
		ProxyChain:              sessionKeyProxyChain,
		NetworkAnonymizationKey: j.params.networkAnonymizationKey,
	}
}
