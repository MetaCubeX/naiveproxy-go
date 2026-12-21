// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
)

const additionalOverheadForIPv6 = 20

// Construct the base session before attaching the Chromium client fields.
// The HTTP/3 half of this constructor lives in net/quic.
func (s *Session) ConstructClientSession(pool *QuicSessionPool, key SessionKey, socket net.Conn, config *QuicConfig, requireConfirmation bool, certVerifyFlags uint32, cryptoConfig *CryptoClientConfig, sslConfig qcrypto.SSLConfig) error {
	s.constructSession(config, expectedUnidirectionalStaticStreams)
	s.sessionKey = key
	s.requireConfirmation = requireConfirmation
	s.pool = pool
	s.reader = newChromiumPacketReader(socket)
	verifyContext := &qcrypto.ProofVerifyContext{CertVerifyFlags: certVerifyFlags, Runner: s.alarmFactory.taskRunner}
	if err := s.cryptoStream.construct(key.ServerID, s, verifyContext, cryptoConfig, sslConfig); err != nil {
		return err
	}
	s.adjustPacketLengthForLocalAddress(s.local)
	return nil
}

// The host supplies a connected socket. Read its endpoint without a DNS lookup.
func socketAddress(addr net.Addr) netip.AddrPort {
	if addr == nil {
		return netip.AddrPort{}
	}
	endpoint, _ := netip.ParseAddrPort(addr.String())
	return endpoint
}

// QuicChromiumClientSession subtracts kAdditionalOverheadForIPv6 when
// GetLocalAddress reports IPv6, including explicit IPv4-mapped IPv6.
func (s *Session) adjustPacketLengthForLocalAddress(local net.Addr) {
	if socketAddress(local).Addr().Is6() {
		s.SetMaxPacketLength(uint64(s.maxPacketLength() - additionalOverheadForIPv6))
	}
}

// CryptoConnect starts the handshake on the network sequence. Early keys
// can be used synchronously once PrepareZeroRttConfig has returned.
func (s *Session) CryptoConnect(ctx context.Context, callback func(error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.err != nil {
		return s.err
	}
	if s.cancel != nil {
		return errors.New("quic: handshake already started")
	}

	config := &s.cryptoStream.sslConfig
	if config.RejectUnusableECHConfig && len(config.ECHConfigList) == 0 {
		return base.ERR_STRICT_ECH_REQUIRED
	}

	events := s.startIO(s.pool.Runner)
	if err := s.cryptoStream.cryptoConnect(events.ctx); err != nil {
		// Keep the detailed QUIC error on the connection. The session
		// attempt observes the net error from CryptoConnect.
		s.closeWithError(err, sendConnectionClosePacket)
		return base.ERR_QUIC_HANDSHAKE_FAILED
	}
	if s.cryptoStream.oneRTTKeysAvailable() {
		return nil
	}
	if !s.requireConfirmation && s.cryptoStream.encryptionEstablished {
		return nil
	}

	events.onConnect = callback
	events.stopWatching = events.runner.WatchCancellation(ctx, s.cancelCryptoConnect)
	return base.ERR_IO_PENDING
}

// StartReading starts the datagram reader. It is safe to
// close the session before transferring the reader to CryptoConnect.
func (s *Session) StartReading() {
	if s.err == nil {
		s.reader.startReadLoop(s.signal)
	}
}

func (s *Session) onReadError(err error, reader *chromiumPacketReader) bool {
	// Each reader owns one socket. Compare readers because a host net.Conn
	// need not be comparable. Old paths and probes cannot close this session.
	if reader != s.reader {
		return false
	}
	// The host does not perform network-change migration via ignore_read_error_.
	e := newConnectionCloseFrame(qPacketReadError, 0, base.MapSystemError(err).Error(), 0)
	e.cause = err
	s.closeWithError(e, silentClose)
	return false
}

func (s *Session) onPacket(reader *chromiumPacketReader, packet []byte, now time.Time) bool {
	s.processUDPPacket(reader, packet, now, now)
	if s.err != nil {
		s.goingAway = true
		return false
	}
	return true
}

// QuicChromiumClientSession::OnConnectionClosed observes the live stream
// count before QuicSession closes the streams.
func (s *Session) onChromiumConnectionClosed() {
	if frame, ok := s.err.(*ConnectionError); ok && s.cryptoStream.oneRTTKeysAvailable() {
		code := frame.internal
		if s.pool != nil && (code == qTooManyRTOS || (code == qNetworkIdleTimeout && s.getNumActiveStreams() > 0)) {
			s.pool.onBlackholeAfterHandshakeConfirmed()
		}
	}
	s.NotifyFactoryOfSessionGoingAway()
	s.onConnectionClosed()
	s.CloseAllHandles()
	s.cancelAllRequests(base.ERR_CONNECTION_CLOSED)
}

// QuicChromiumClientSession::OnCryptoHandshakeComplete. This is separate
// from confirming an alternative service when a session goes away.
func (s *Session) onCryptoHandshakeComplete() {
	if s.pool != nil {
		s.pool.SetHasQuicEverWorkedOnCurrentNetwork(true)
	}
}

func (s *Session) GoingAway() bool {
	return s.goingAway || s.err != nil
}

// SessionHandle is owned by a QuicSessionRequest, a connect job or a
// proxy socket. Closing the connection detaches it before failing requests.
type SessionHandle interface {
	OnSessionClosed()
}

func (s *Session) AddHandle(handle SessionHandle) {
	if s.GoingAway() {
		handle.OnSessionClosed()
		return
	}
	if s.handles == nil {
		s.handles = make(map[SessionHandle]struct{})
	}
	s.handles[handle] = struct{}{}
}

func (s *Session) RemoveHandle(handle SessionHandle) {
	delete(s.handles, handle)
}

func (s *Session) CloseAllHandles() {
	for handle := range s.handles {
		delete(s.handles, handle)
		handle.OnSessionClosed()
	}
}

// StreamRequest is the request owned by the HTTP/3 session handle.
// Success runs on the network sequence and may reenter the transport.
// Failure posts its callback so session teardown can finish first.
type StreamRequest interface {
	SetStream(*Stream)
	OnRequestCompleteSuccess(*Stream)
	OnRequestCompleteFailure(error)
}

func (s *Session) TryCreateStream(request StreamRequest) error {
	if s.GoAwayReceived() {
		return base.ERR_CONNECTION_CLOSED
	}
	if s.err != nil {
		return base.ERR_CONNECTION_CLOSED
	}
	if s.goingAway {
		return base.ERR_CONNECTION_CLOSED
	}

	canOpenNext := s.canOpenNextOutgoingBidirectionalStream()
	if canOpenNext {
		request.SetStream(s.CreateOutgoingReliableStreamImpl())
		return nil
	}

	// CanOpenNextOutgoingBidirectionalStream may close the connection.
	if s.err != nil {
		return base.ERR_CONNECTION_CLOSED
	}
	s.streamRequests.PushBack(request)
	return base.ERR_IO_PENDING
}

// CancelRequest removes an outstanding request for stream credit.
func (s *Session) CancelRequest(request StreamRequest) bool {
	for it := s.streamRequests.Front(); it != nil; it = it.Next() {
		if it.Value == request {
			s.streamRequests.Remove(it)
			return true
		}
	}
	return false
}

func (s *Session) cancelAllRequests(err error) {
	for s.streamRequests.Len() != 0 {
		request := s.streamRequests.Remove(s.streamRequests.Front()).(StreamRequest)
		request.OnRequestCompleteFailure(err)
	}
}

func (s *Session) shouldCreateIncomingStream(id uint32) bool {
	if s.err != nil {
		return false
	}
	if s.GoAwayReceived() {
		return false
	}
	if s.goingAway {
		return false
	}
	// STREAM and RESET_STREAM reject the reserved ID before admission.
	// IsClientInitiatedStreamId tests the low bit on IETF stream IDs.
	if isClientInitiatedStreamID(id) || isBidirectionalStreamID(id) {
		s.closeConnection(qInvalidStreamID, "Server created non write unidirectional stream", sendConnectionClosePacket)
		return false
	}
	return true
}

func (s *Session) createIncomingStream(id uint32) *Stream {
	if !s.shouldCreateIncomingStream(id) {
		return nil
	}
	return s.createIncomingReliableStreamImpl(id)
}

func (s *Session) createIncomingReliableStreamImpl(id uint32) *Stream {
	stream := newSpdyStream(id, s)
	s.activateStream(stream)
	s.numTotalStreams++
	return stream
}

// CreateOutgoingReliableStreamImpl allocates the next request stream.
// TryCreateStream and OnCanCreateNewOutgoingStream check credit first.
func (s *Session) CreateOutgoingReliableStreamImpl() *Stream {
	id := s.getNextOutgoingBidirectionalStreamID()
	stream := newSpdyStream(id, s)
	s.activateStream(stream)
	s.numTotalStreams++
	return stream
}

// QuicChromiumClientSession rechecks the bidirectional queue on either
// MAX_STREAMS update. Static HTTP/3 streams never enter this queue.
func (s *Session) onCanCreateNewOutgoingStream(unidirectional bool) {
	for s.canOpenNextOutgoingBidirectionalStream() && s.streamRequests.Len() != 0 &&
		s.cryptoStream.encryptionEstablished && !s.GoAwayReceived() && !s.goingAway && s.err == nil {
		request := s.streamRequests.Remove(s.streamRequests.Front()).(StreamRequest)
		request.OnRequestCompleteSuccess(s.CreateOutgoingReliableStreamImpl())
	}
}

func (s *Session) NumPendingStreamRequests() int {
	return s.streamRequests.Len()
}

func (s *Session) onChromiumConfigNegotiated() {
	s.connectionMigrationDisabled = s.config().connectionMigrationDisabled.hasReceiveValue
	if s.config().receivedConnectionOptions != nil {
		s.receivedConnectionOptions = append([]uint32{}, s.config().receivedConnectionOptions...)
	}
	s.onConfigNegotiated()
}

func (s *Session) onChromiumTLSHandshakeComplete() {
	s.runConnectCallback()
	s.onCryptoHandshakeComplete()
	s.onTLSHandshakeComplete()
}

func (s *Session) onNewEncryptionKeyAvailable(level encryptionLevel, encrypter *quicCrypter) {
	if level == earlyData {
		s.attemptedZeroRTT = true
	}
	s.onSpdyNewEncryptionKeyAvailable(level, encrypter)
	if s.err == nil && !s.requireConfirmation && level == earlyData {
		s.runConnectCallback()
	}
}

// OnWriteComplete and the posted WriteToNewSocket both resume the
// connection before dispatching the next read or alarm callback.
func (s *Session) onWriteUnblocked(now time.Time) {
	if s.err != nil {
		return
	}
	m := s.migration
	// A reverse challenge can arrive in the packet that promoted this
	// socket. Send the retained response before any queued traffic or PING.
	if m != nil && m.sendPacketAfterMigration && len(m.packetReaders) != 0 {
		path := m.packetReaders[len(m.packetReaders)-1]
		if data := path.pendingResponse; data != nil && path.writer == s.writer {
			path.pendingResponse = nil
			f := s.scopedPacketFlusher(nil, now)
			s.sendPathResponse(data, path.reader, now)
			f.close()
			if s.writer.isWriteBlocked() || s.err != nil {
				m.sendPacketAfterMigration = false
				return
			}
		}
	}
	s.quicConnection.onCanWrite(now)
	if m != nil && m.sendPacketAfterMigration {
		m.sendPacketAfterMigration = false
		if !s.writer.isWriteBlocked() && s.err == nil {
			level := s.framer.getEncryptionLevelToSendApplicationData()
			s.sendPingAtLevel(level, now)
		}
	}
}

func (s *Session) NotifyFactoryOfSessionGoingAway() {
	s.goingAway = true
	if s.pool != nil {
		s.pool.OnSessionGoingAway(s)
	}
}
