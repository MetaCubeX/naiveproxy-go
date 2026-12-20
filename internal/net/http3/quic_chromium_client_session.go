// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5.

// Package http3 maps proxy requests to HTTP/3 control and request streams.
package http3

import (
	"context"
	"crypto/rand"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/quic"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	qh "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/http"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

const quicMaxHeaderListSize = 256 * 1024

// Session owns the HTTP/3 streams and QPACK state on the network sequence.
type Session struct {
	conn   *core.Session
	done   chan struct{}
	h3     *qh.SpdySession
	active map[uint64]*Stream
	err    error

	sessionPool        *SessionPool
	sessionAliasKey    quic.SessionAliasKey
	cryptoConfigHandle cryptoClientConfigHandle

	acceptCHEntriesReceivedViaALPS map[url.SchemeHostPort]string
	receivedOrigins                map[url.SchemeHostPort]struct{}
	runner                         interface{ PostTask(func()) bool }
}

// SessionHandle belongs to one tunnel request. Each handle can have one
// outstanding StreamRequest, even when several handles use the same session.
type SessionHandle struct {
	session       *Session
	streamRequest *streamRequest
}

func newSessionHandle(session *Session) *SessionHandle {
	h := &SessionHandle{session: session}
	session.addHandle(h)
	return h
}

// CloseAllHandles invalidates every attached handle before pending
// requests fail, independently of the pool removing its last alias.
func (h *SessionHandle) IsConnected() bool {
	return h != nil && h.session != nil && !h.session.conn.HandlesClosed()
}

func (h *SessionHandle) RequestStream(ctx context.Context, callback func(error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if h.streamRequest != nil {
		panic("QUIC stream request already pending")
	}
	if !h.IsConnected() || h.session.conn.GoingAway() {
		return base.ERR_CONNECTION_CLOSED
	}

	h.streamRequest = &streamRequest{session: h}
	return h.streamRequest.startRequest(callback)
}

func (h *SessionHandle) ReleaseStream() *streamHandle {
	stream := h.streamRequest.releaseStream()
	h.streamRequest = nil
	return stream
}

func (h *SessionHandle) CancelRequest() {
	if r := h.streamRequest; r != nil {
		h.streamRequest = nil
		r.callback = nil
		h.session.conn.CancelStreamRequest(r)
		if r.stream != nil {
			_ = r.stream.Close()
		}
	}
}

func (h *SessionHandle) tryCreateStream(request *streamRequest) error {
	if !h.IsConnected() {
		return base.ERR_CONNECTION_CLOSED
	}
	return h.session.tryCreateStream(request)
}

func newClientSession(conn *core.Session, pool *SessionPool, key quic.SessionAliasKey, handle cryptoClientConfigHandle) *Session {
	s := &Session{
		conn:               conn,
		done:               make(chan struct{}),
		h3:                 qh.NewSpdySession(),
		active:             make(map[uint64]*Stream),
		sessionAliasKey:    key,
		sessionPool:        pool,
		cryptoConfigHandle: handle,
	}
	if pool != nil {
		s.runner = pool.Runner
	}
	s.h3.ControlStreamVisitor = s
	return s
}

func (s *Session) initialize() error {
	s.h3.SetMaxInboundHeaderListSize(quicMaxHeaderListSize)
	if err := s.conn.Initialize(s); err != nil {
		return err
	}
	s.h3.Initialize(s.openStaticStream, rand.Reader)
	return nil
}

// QuicSpdySession::OnHttp3GoAway validates the ID before invoking
// the Chromium session callback.
func (s *Session) OnHttp3GoAway(id uint64) {
	s.notifyFactoryOfSessionGoingAway()
	s.performActionOnActiveStreams(func(st *Stream) bool {
		st.onHTTP3GoAway(id)
		return true
	})
}

func (st *Stream) onHTTP3GoAway(id uint64) {
	if st.ID() >= id {
		// OnHttp3GoAway calls QuicChromiumClientStream::OnError.
		// The handle detaches, so a later Disconnect cannot reset
		// the transport stream.
		st.onError(base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED)
		st.raw.DetachHandle(base.ERR_QUIC_GOAWAY_REQUEST_CAN_BE_RETRIED)
	}
}

func (s *Session) OnAcceptCHFrameReceivedViaAlps(frame qh.AcceptCHFrame) {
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

// Only an ACCEPT_CH frame delivered via ALPS affects the session.
func (s *Session) OnAcceptCHFrame(qh.AcceptCHFrame) {}

// QuicParams enables ORIGIN by default. This pool only reuses sessions
// for the same proxy and has no cross-origin connection attempts to wake.
func (s *Session) OnOriginFrame(frame qh.OriginFrame) {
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
		if s.receivedOrigins == nil {
			s.receivedOrigins = make(map[url.SchemeHostPort]struct{})
		}
		s.receivedOrigins[origin] = struct{}{}
	}
}

func (s *Session) addHandle(handle *SessionHandle) {
	if s.conn.GoingAway() {
		handle.session = nil
		return
	}
	// Attached handles observe the shared HandlesClosed flag on the transport.
}

func (s *Session) GetAcceptCHViaALPS(schemeHostPort url.SchemeHostPort) string {
	value, found := s.acceptCHEntriesReceivedViaALPS[schemeHostPort]
	if !found {
		return ""
	}
	return value
}

func (s *Session) OnApplicationState(data []byte) { s.conn.SetApplicationState(data) }

func (s *Session) onConnectionClosed() {
	if s.err == nil {
		s.err = protocolError(s.conn.Err())
	}
	if s.err == nil {
		s.err = base.ERR_CONNECTION_CLOSED
	}
	s.notifyFactoryOfSessionGoingAway()
	// QuicSession::OnConnectionClosed closes each non-static stream.
	// Its handle derives the result from the stream and connection state
	// unless an earlier OnError (e.g. GOAWAY) already detached it.
	s.performActionOnActiveStreams(func(stream *Stream) bool {
		stream.onClose()
		return true
	})

	s.h3.Close()
	// InvokeCallbacksOnClose was posted by the streams. Release the
	// session only after those callbacks have run on the same sequence.
	s.runner.PostTask(func() {
		s.notifyFactoryOfSessionClosed()
		close(s.done)
	})
}

// Record the local error for stream callbacks before starting shutdown.
func (s *Session) closeSessionOnError(netError error, quicError uint32) {
	if s.err == nil && s.conn.Err() == nil {
		s.err = netError
		s.notifyAllStreamsOfError(netError)
		s.notifyFactoryOfSessionGoingAway()
	}
	s.conn.RequestClose(quicError, "net error")
}

// The transport handles CanOpenNextOutgoingBidirectionalStream, the
// pending request queue and CancelRequest under its own connection lock.
func (s *Session) tryCreateStream(request *streamRequest) error {
	if s.h3.GoAwayReceived {
		return base.ERR_CONNECTION_CLOSED
	}
	if s.err != nil {
		return base.ERR_CONNECTION_CLOSED
	}

	raw, rv := s.conn.TryCreateStream(request)
	if rv == nil {
		request.stream = s.createOutgoingReliableStreamImpl(raw).createHandle()
		return nil
	}
	if rv != base.ERR_IO_PENDING {
		return base.ERR_CONNECTION_CLOSED
	}
	return base.ERR_IO_PENDING
}

func (s *Session) createOutgoingReliableStreamImpl(raw *core.Stream) *Stream {
	stream := newStream(s, raw)
	s.active[raw.ID()] = stream
	return stream
}

func (s *Session) notifyAllStreamsOfError(netError error) {
	s.performActionOnActiveStreams(func(stream *Stream) bool {
		stream.onError(netError)
		return true
	})
}

func (s *Session) notifyFactoryOfSessionGoingAway() {
	s.conn.NotifySessionGoingAway()
	if pool := s.sessionPool; pool != nil {
		pool.onSessionGoingAway(s)
	}
}

func (s *Session) notifyFactoryOfSessionClosed() {
	if pool := s.sessionPool; pool != nil {
		pool.onSessionClosed(s)
	}
}

// quiche/quic/core/quic_session.cc, QuicSession::PerformActionOnActiveStreams.
// Keep dynamic streams with detached handles until the transport closes
// them. Static streams and transport-only zombies are excluded.
// Take a snapshot before invoking callbacks that can detach handles.
func (s *Session) performActionOnActiveStreams(action func(*Stream) bool) {
	streams := make([]*Stream, 0, len(s.active))
	for _, stream := range s.active {
		streams = append(streams, stream)
	}
	for _, stream := range streams {
		if !action(stream) {
			return
		}
	}
}

func (s *Session) createHandle() *SessionHandle {
	return newSessionHandle(s)
}
