// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5.

// Package quic maps proxy requests to HTTP/3 control and request streams.
package quic

import (
	"container/list"
	"context"
	"fmt"
	"net"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

const (
	quicMaxHeaderListSize     = 256 * 1024
	additionalOverheadForIPv6 = 20
)

func getEchModeForHost(sslConfigService ssl.ConfigService, host string) base.EchMode {
	chromium.Check(sslConfigService != nil, "missing QUIC SSL configuration service")
	return sslConfigService.GetEchMode(host)
}

type taskRunner interface {
	PostTask(func()) bool
}

// Session owns the HTTP/3 streams and QPACK state on the network sequence.
type Session struct {
	*core.SpdySession
	sessionAliasKey                SessionAliasKey
	cryptoConfigHandle             cryptoClientConfigHandle
	sessionPool                    *SessionPool
	enableOriginFrame              bool
	handles                        map[*SessionHandle]struct{}
	streamRequests                 list.List // StreamRequestQueue
	numTotalStreams                uint
	runner                         taskRunner
	acceptCHEntriesReceivedViaALPS map[url.SchemeHostPort]string
	receivedOrigins                chromium.OrderedSet[url.SchemeHostPort]

	err error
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
	if !h.IsConnected() || h.session.GoingAway {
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
		h.session.cancelRequest(request)
	}
}

func (h *SessionHandle) tryCreateStream(request *streamRequest) error {
	if !h.IsConnected() {
		return base.ERR_CONNECTION_CLOSED
	}
	return h.session.tryCreateStream(request)
}

func newClientSession(connection *core.Session, socket net.Conn, pool *SessionPool, key SessionAliasKey, config *core.QuicConfig, requireConfirmation bool, certVerifyFlags uint32, handle cryptoClientConfigHandle, echConfigList []byte) (*Session, error) {
	s := &Session{
		SpdySession:        core.NewSpdySession(connection, config),
		sessionAliasKey:    key,
		cryptoConfigHandle: handle,
		sessionPool:        pool,
		enableOriginFrame:  pool.params.EnableOriginFrame,
		runner:             pool.Runner,
	}
	connection.RequireConfirmation = requireConfirmation
	s.ControlStreamVisitor = s
	echMode := getEchModeForHost(pool.sslConfigService, key.SessionKey.ServerID.Host)
	connection.AddPacketReader(socket)
	verifyContext := &qcrypto.ProofVerifyContext{CertVerifyFlags: certVerifyFlags, Runner: pool.Runner}
	sslConfig := ssl.GetQUICSSLConfig(pool.sslConfigService, echMode, echConfigList)
	if err := connection.CreateQuicCryptoClientStream(key.SessionKey.ServerID, verifyContext, handle.getConfig(), sslConfig); err != nil {
		return nil, err
	}
	if core.SocketAddress(connection.LocalAddr()).Addr().Is6() {
		connection.SetMaxPacketLength(uint64(connection.MaxPacketLength() - additionalOverheadForIPv6))
	}
	return s, nil
}

// Erasing the owning pool entry destroys the Chromium session. Any
// posted weak notification now sees a detached pool. Host socket cleanup
// belongs to the connection and may still be in progress.
func (s *Session) destroy() {
	if s.streamRequests.Len() != 0 {
		s.cancelAllRequests(base.ERR_UNEXPECTED)
	}
	s.sessionPool = nil
	s.cryptoConfigHandle.release()
	s.SpdySession.Close()
}

func (s *Session) initialize() error {
	s.SetMaxInboundHeaderListSize(quicMaxHeaderListSize)
	return s.SpdySession.Initialize()
}

func (s *Session) OnHttp3GoAway(id uint64) {
	s.SpdySession.OnHttp3GoAway(id)
	s.notifyFactoryOfSessionGoingAway()

	s.PerformActionOnActiveStreams(func(stream *core.Stream) bool {
		if uint64(stream.ID()) >= id {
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

func (s *Session) AddHandle(handle *SessionHandle) {
	if s.GoingAway {
		handle.OnSessionClosed()
		return
	}
	if s.handles == nil {
		s.handles = make(map[*SessionHandle]struct{})
	}
	s.handles[handle] = struct{}{}
}

func (s *Session) RemoveHandle(handle *SessionHandle) {
	delete(s.handles, handle)
}

func (s *Session) tryCreateStream(request *streamRequest) error {
	if s.GoAwayReceived() {
		return base.ERR_CONNECTION_CLOSED
	}
	if !s.IsConnected() {
		return base.ERR_CONNECTION_CLOSED
	}
	if s.GoingAway {
		return base.ERR_CONNECTION_CLOSED
	}

	canOpenNext := s.CanOpenNextOutgoingBidirectionalStream()
	if canOpenNext {
		request.stream = s.createOutgoingReliableStreamImpl(0).createHandle()
		return nil
	}

	// CanOpenNextOutgoingBidirectionalStream may close the connection.
	if !s.IsConnected() {
		return base.ERR_CONNECTION_CLOSED
	}
	request.pendingStartTime = chromium.TimeTicksNow()
	s.streamRequests.PushBack(request)
	return base.ERR_IO_PENDING
}

func (s *Session) cancelRequest(request *streamRequest) {
	for it := s.streamRequests.Front(); it != nil; it = it.Next() {
		if it.Value == request {
			s.streamRequests.Remove(it)
			return
		}
	}
}

func (s *Session) createOutgoingReliableStreamImpl(maxStreamLimitPendingDelay time.Duration) *Stream {
	stream := newStream(s.GetNextOutgoingBidirectionalStreamID(), s, maxStreamLimitPendingDelay)
	s.ActivateStream(stream.Stream)
	s.numTotalStreams++
	return stream
}

func (s *Session) GetAcceptCHViaALPS(schemeHostPort url.SchemeHostPort) string {
	value, found := s.acceptCHEntriesReceivedViaALPS[schemeHostPort]
	if !found {
		return ""
	}
	return value
}

func (s *Session) CreateIncomingReliableStreamImpl(id uint32) *core.Stream {
	stream := newStream(id, s, noStreamLimitPendingDelay)
	s.ActivateStream(stream.Stream)
	s.numTotalStreams++
	return stream.Stream
}

// QuicChromiumClientSession rechecks the bidirectional queue on either
// MAX_STREAMS update. Static HTTP/3 streams never enter this queue.
func (s *Session) OnCanCreateNewOutgoingStream(unidirectional bool) {
	for s.CanOpenNextOutgoingBidirectionalStream() && s.streamRequests.Len() != 0 &&
		s.IsEncryptionEstablished() && !s.GoAwayReceived() && !s.GoingAway && s.IsConnected() {
		front := s.streamRequests.Front()
		request := front.Value.(*streamRequest)
		pendingWaitTime := chromium.TimeTicksNow().Sub(request.pendingStartTime)
		s.streamRequests.Remove(front)
		request.onRequestCompleteSuccess(s.createOutgoingReliableStreamImpl(pendingWaitTime).createHandle())
	}
}

func protocolError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", base.ERR_QUIC_PROTOCOL_ERROR, err)
}

// OnConnectionClosed observes the live stream count before QuicSession
// tears down the streams. The pool releases HTTP/3 state on removal.
func (s *Session) OnConnectionClosed(frame *core.ConnectionError) {
	if frame != nil && s.OneRTTKeysAvailable() {
		code := frame.InternalCode()
		if s.sessionPool != nil && (code == core.QUICTooManyRTOs || (code == core.QUICNetworkIdleTimeout && s.GetNumActiveStreams() > 0)) {
			s.sessionPool.onBlackholeAfterHandshakeConfirmed()
		}
	}
	s.notifyFactoryOfSessionGoingAway()
	s.SpdySession.OnConnectionClosed(frame)
	if s.err == nil {
		s.err = protocolError(s.SpdySession.Err())
	}
	if s.err == nil {
		s.err = base.ERR_CONNECTION_CLOSED
	}
	s.CloseAllHandles()
	s.cancelAllRequests(base.ERR_CONNECTION_CLOSED)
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

func (s *Session) CloseAllHandles() {
	for handle := range s.handles {
		delete(s.handles, handle)
		handle.OnSessionClosed()
	}
}

func (s *Session) cancelAllRequests(err error) {
	for s.streamRequests.Len() != 0 {
		request := s.streamRequests.Remove(s.streamRequests.Front()).(*streamRequest)
		request.onRequestCompleteFailure(err)
	}
}

func (s *Session) createHandle() *SessionHandle {
	return newSessionHandle(s)
}

func (s *Session) notifyFactoryOfSessionGoingAway() {
	s.GoingAway = true
	if s.sessionPool != nil {
		s.sessionPool.onSessionGoingAway(s)
	}
}

// Post after stream callbacks, as in NotifyFactoryOfSessionClosedLater.
// CloseSessionOnError can remove the owning entry before this task runs.
func (s *Session) notifyFactoryOfSessionClosedLater() {
	s.GoingAway = true
	s.runner.PostTask(s.notifyFactoryOfSessionClosed)
}

func (s *Session) notifyFactoryOfSessionClosed() {
	s.GoingAway = true
	if s.sessionPool != nil {
		s.sessionPool.onSessionClosed(s)
	}
}

func (s *Session) OnCryptoHandshakeComplete() {
	if s.sessionPool != nil {
		s.sessionPool.setHasQuicEverWorkedOnCurrentNetwork(true)
	}
}
