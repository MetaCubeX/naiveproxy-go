// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5.

// Package quic maps proxy requests to HTTP/3 control and request streams.
package quic

import (
	"context"
	"fmt"
	"net"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

const quicMaxHeaderListSize = 256 * 1024

type taskRunner interface {
	PostTask(func()) bool
}

// Session owns the HTTP/3 streams and QPACK state on the network sequence.
type Session struct {
	*core.SpdySession
	done chan struct{}
	err  error

	sessionPool        *SessionPool
	sessionAliasKey    core.SessionAliasKey
	cryptoConfigHandle cryptoClientConfigHandle

	acceptCHEntriesReceivedViaALPS map[url.SchemeHostPort]string
	enableOriginFrame              bool
	receivedOrigins                chromium.OrderedSet[url.SchemeHostPort]
	runner                         taskRunner
}

// SessionHandle belongs to one tunnel request. Each handle can have one
// outstanding StreamRequest, even when several handles use the same session.
type SessionHandle struct {
	session       *Session
	streamRequest *streamRequest
	// The network sequence and socket addresses outlive the live session.
	runner taskRunner
	*core.SocketAddresses
}

func newSessionHandle(session *Session) *SessionHandle {
	h := &SessionHandle{session: session, runner: session.runner, SocketAddresses: session.SocketAddresses}
	session.AddHandle(h)
	return h
}

// Close releases an owned request after unregistering the handle, as in
// QuicChromiumClientSession::Handle::~Handle.
func (h *SessionHandle) Close() {
	if h.session != nil {
		h.session.RemoveHandle(h)
	}
	if request := h.streamRequest; request != nil {
		h.streamRequest = nil
		request.close()
	}
	h.session = nil
}

// OnSessionClosed runs before CancelAllRequests posts its completions.
func (h *SessionHandle) OnSessionClosed() {
	h.session = nil
}

func (h *SessionHandle) IsConnected() bool {
	return h != nil && h.session != nil
}

func (h *SessionHandle) RequestStream(ctx context.Context, callback func(error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	chromium.Check(h.streamRequest == nil, "QUIC stream request already pending")
	if !h.IsConnected() || h.session.GoingAway() {
		return base.ERR_CONNECTION_CLOSED
	}

	h.streamRequest = &streamRequest{session: h}
	return h.streamRequest.startRequest(callback)
}

func (h *SessionHandle) ReleaseStream() *streamHandle {
	chromium.Check(h.streamRequest != nil, "missing QUIC stream request")
	request := h.streamRequest
	stream := request.releaseStream()
	h.streamRequest = nil
	request.close()
	return stream
}

func (h *SessionHandle) cancelRequest(request *streamRequest) {
	if h.session != nil {
		h.session.SpdySession.CancelRequest(request)
	}
}

func (h *SessionHandle) tryCreateStream(request *streamRequest) error {
	if !h.IsConnected() {
		return base.ERR_CONNECTION_CLOSED
	}
	return h.session.TryCreateStream(request)
}

func newClientSession(connection *core.Session, socket net.Conn, pool *SessionPool, key core.SessionAliasKey, config *core.QuicConfig, requireConfirmation bool, certVerifyFlags uint32, handle cryptoClientConfigHandle, echConfigList []byte) (*Session, error) {
	s := &Session{
		SpdySession:        core.NewSpdySession(connection),
		done:               make(chan struct{}),
		sessionAliasKey:    key,
		cryptoConfigHandle: handle,
		sessionPool:        pool,
		enableOriginFrame:  pool.params.EnableOriginFrame,
		runner:             pool.Runner,
	}
	sslConfig := pool.sslClientContext.GetQUICSSLConfig(key.SessionKey.ServerID.Host, echConfigList)
	if err := connection.ConstructClientSession(pool.QuicSessionPool, key.SessionKey, socket, config, requireConfirmation, certVerifyFlags, handle.getConfig(), sslConfig); err != nil {
		return nil, err
	}
	s.ControlStreamVisitor = s
	return s, nil
}

func (s *Session) initialize() error {
	s.SetMaxInboundHeaderListSize(quicMaxHeaderListSize)
	return s.SpdySession.Initialize()
}

func (s *Session) OnHttp3GoAway(id uint64) {
	s.SpdySession.OnHttp3GoAway(id)
	// Closing the connection destroys its active streams synchronously in
	// QUICHE. Do not turn an invalid GOAWAY into a retry during Go teardown.
	if !s.IsConnected() {
		return
	}
	s.NotifyFactoryOfSessionGoingAway()

	s.PerformActionOnActiveStreams(func(stream *core.Stream) bool {
		if stream.ID() >= id {
			if client := stream.ClientStream(); client != nil {
				client.OnError(base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED)
			}
		}
		return true
	})
}

func (s *Session) OnAcceptCHFrameReceivedViaAlps(frame core.AcceptCHFrame) {
	for _, entry := range frame.Entries {
		originURL := url.NewGURL(entry.Origin)
		schemeHostPort := url.SchemeHostPortFromURL(originURL)
		serialized := schemeHostPort.Serialize()
		if serialized == "" || entry.Origin != serialized {
			continue
		}
		if s.acceptCHEntriesReceivedViaALPS == nil {
			s.acceptCHEntriesReceivedViaALPS = make(map[url.SchemeHostPort]string)
		}
		if _, exists := s.acceptCHEntriesReceivedViaALPS[schemeHostPort]; !exists {
			s.acceptCHEntriesReceivedViaALPS[schemeHostPort] = entry.Value
		}
	}
}

// QuicParams enables ORIGIN by default. This pool only reuses sessions
// for the same proxy and has no cross-origin connection attempts to wake.
func (s *Session) OnOriginFrame(frame core.OriginFrame) {
	if !s.enableOriginFrame {
		return
	}
	const maxOriginCount = 20
	for _, originStr := range frame.Origins {
		if len(s.receivedOrigins) >= maxOriginCount {
			return
		}
		originURL := url.NewGURL(originStr + "/")
		if !originURL.IsValid() || originURL.Path() != "/" {
			continue
		}
		origin := url.SchemeHostPortFromURL(originURL)
		if !origin.IsValid() {
			continue
		}
		s.receivedOrigins.Insert(origin)
	}
}

func (s *Session) GetAcceptCHViaALPS(schemeHostPort url.SchemeHostPort) string {
	value, found := s.acceptCHEntriesReceivedViaALPS[schemeHostPort]
	if !found {
		return ""
	}
	return value
}

func protocolError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", base.ERR_QUIC_PROTOCOL_ERROR, err)
}

func (s *Session) onConnectionClosed() {
	if s.err == nil {
		s.err = protocolError(s.SpdySession.Err())
	}
	if s.err == nil {
		s.err = base.ERR_CONNECTION_CLOSED
	}
	// QuicSession::OnConnectionClosed has already called OnClose on every
	// non-static stream, including streams with a detached handle.
	s.SpdySession.Close()
	s.notifyFactoryOfSessionClosedLater()
}

// Record the local error for stream callbacks before starting shutdown.
func (s *Session) closeSessionOnError(netError error, quicError uint32) {
	if s.IsConnected() {
		s.err = netError
		s.notifyAllStreamsOfError(netError)
		s.RequestClose(quicError, "net error")
	}
	s.CloseAllHandles()
	s.notifyFactoryOfSessionClosed()
}

func (s *Session) notifyAllStreamsOfError(netError error) {
	s.PerformActionOnActiveStreams(func(stream *core.Stream) bool {
		if client := stream.ClientStream(); client != nil {
			client.OnError(netError)
		}
		return true
	})
}

// OnConnectionClosed posts this after the stream callbacks. An explicit
// CloseSessionOnError can have already removed the session from its pool.
func (s *Session) notifyFactoryOfSessionClosedLater() {
	s.runner.PostTask(func() {
		s.notifyFactoryOfSessionClosed()
		close(s.done)
	})
}

func (s *Session) notifyFactoryOfSessionClosed() {
	if pool := s.sessionPool; pool != nil {
		s.sessionPool = nil
		pool.onSessionClosed(s)
	}
}

func (s *Session) createHandle() *SessionHandle {
	return newSessionHandle(s)
}
