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
	"github.com/metacubex/naiveproxy-go/internal/net/quic"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
)

const additionalOverheadForIPv6 = 20

// Construct the base session before attaching the Chromium client fields.
// The HTTP/3 half of this constructor lives in net/http3.
func (s *Session) constructClientSession(pool *QuicSessionPool, key quic.SessionKey, socket net.Conn, config *quicConfig, requireConfirmation bool, cryptoConfig *qcrypto.ClientConfig) error {
	s.constructSession(config, expectedUnidirectionalStaticStreams)
	s.sessionKey = key
	s.requireConfirmation = requireConfirmation
	s.pool = pool
	s.reader = newChromiumPacketReader(socket)
	if err := s.cryptoStream.construct(s, cryptoConfig); err != nil {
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
		s.setMaxPacketLength(uint64(s.maxPacketLength() - additionalOverheadForIPv6))
	}
}

// CryptoConnect starts the handshake on the network sequence. Early keys
// can be used synchronously once PrepareZeroRttConfig has returned.
func (s *Session) CryptoConnect(ctx context.Context, callback func(error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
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

	runCtx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	events := &sessionIO{ctx: runCtx, runner: s.pool.Runner}
	s.startIO(events)
	if err := s.cryptoStream.cryptoConnect(runCtx); err != nil {
		s.fail(err, false)
		return err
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

// StartReading posts the single outstanding datagram read. It is safe to
// close the session before transferring the reader to CryptoConnect.
func (s *Session) StartReading() {
	s.mu.Lock()
	defer s.mu.Unlock()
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
	s.fail(e, true)
	return false
}

func (s *Session) onChromiumPacket(packet []byte, now time.Time) bool {
	err := s.processUDPPacket(packet, now, now)
	s.fail(err, s.silent)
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
	s.notifyFactoryOfSessionGoingAway()
	s.onConnectionClosed()
	s.handlesClosed = true
	s.cancelAllRequests(s.err)
}

// QuicChromiumClientSession::OnCryptoHandshakeComplete. This is separate
// from confirming an alternative service when a session goes away.
func (s *Session) onCryptoHandshakeComplete() {
	if s.pool != nil {
		s.pool.SetHasQuicEverWorkedOnCurrentNetwork(true)
	}
}

// GoingAway is read by AddHandle under the pool lock. Only the transport
// lock may be acquired there, since GOAWAY also removes the pool alias.
func (s *Session) GoingAway() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.goingAway || s.err != nil
}

// HandlesClosed reports CloseAllHandles. A GOAWAY by itself only prevents
// acquiring new handles. Posted close tasks may run before socket cleanup.
func (s *Session) HandlesClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handlesClosed
}

// StreamRequest is the transport part of one Chromium StreamRequest.
type StreamRequest struct {
	// PostComplete enqueues a task without reentering the transport.
	// It is called only for a pending request that was not canceled.
	PostComplete func(*Stream, error)
}

func (r *StreamRequest) onRequestCompleteSuccess(stream *Stream) {
	r.PostComplete(stream, nil)
}

func (r *StreamRequest) onRequestCompleteFailure(err error) {
	r.PostComplete(nil, err)
}

func (s *Session) TryCreateStream(request *StreamRequest) (*Stream, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	if s.goingAway {
		return nil, net.ErrClosed
	}

	canOpenNext := s.canOpenNextOutgoingBidirectionalStream()
	if canOpenNext {
		return s.createOutgoingReliableStreamImpl(), nil
	}

	// CanOpenNextOutgoingBidirectionalStream may close the connection.
	if s.err != nil {
		return nil, s.err
	}
	s.streamRequests = append(s.streamRequests, request)
	return nil, base.ERR_IO_PENDING
}

func (s *Session) CancelStreamRequest(request *StreamRequest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cancelRequest(request)
}

func (s *Session) cancelRequest(request *StreamRequest) {
	for i, pending := range s.streamRequests {
		if pending == request {
			copy(s.streamRequests[i:], s.streamRequests[i+1:])
			last := len(s.streamRequests) - 1
			s.streamRequests[last] = nil
			s.streamRequests = s.streamRequests[:last]
			return
		}
	}
}

func (s *Session) cancelAllRequests(err error) {
	for len(s.streamRequests) != 0 {
		request := s.streamRequests[0]
		s.streamRequests[0] = nil
		s.streamRequests = s.streamRequests[1:]
		request.onRequestCompleteFailure(err)
	}
	s.streamRequests = nil
}

func (s *Session) shouldCreateIncomingStream(id uint32) (bool, error) {
	if s.err != nil {
		return false, nil
	}
	// The HTTP/3 session owns goaway_received(). It calls
	// NotifySessionGoingAway synchronously before returning to the framer.
	if s.goingAway {
		return false, nil
	}
	// STREAM and RESET_STREAM reject the reserved ID before admission.
	// IsClientInitiatedStreamId tests the low bit on IETF stream IDs.
	if isClientInitiatedStreamID(id) || isBidirectionalStreamID(id) {
		return false, newConnectionCloseFrame(qInvalidStreamID, 0, "Server created non write unidirectional stream", s.framer.currentFrameType)
	}
	return true, nil
}

func (s *Session) createIncomingStream(id uint32) (*Stream, error) {
	if ok, err := s.shouldCreateIncomingStream(id); !ok {
		return nil, err
	}
	return s.createIncomingReliableStreamImpl(id), nil
}

func (s *Session) createIncomingReliableStreamImpl(id uint32) *Stream {
	stream := newSpdyStream(id, s)
	s.activateStream(stream)
	s.numTotalStreams++
	return stream
}

func (s *Session) createOutgoingReliableStreamImpl() *Stream {
	id := s.getNextOutgoingBidirectionalStreamID()
	stream := newSpdyStream(id, s)
	s.activateStream(stream)
	s.numTotalStreams++
	return stream
}

// QuicChromiumClientSession rechecks the bidirectional queue on either
// MAX_STREAMS update. Static HTTP/3 streams never enter this queue.
func (s *Session) onCanCreateNewOutgoingStream(unidirectional bool) {
	for s.canOpenNextOutgoingBidirectionalStream() && len(s.streamRequests) != 0 &&
		s.cryptoStream.encryptionEstablished && !s.goingAway && s.err == nil {
		request := s.streamRequests[0]
		s.streamRequests[0] = nil
		s.streamRequests = s.streamRequests[1:]
		request.onRequestCompleteSuccess(s.createOutgoingReliableStreamImpl())
	}
}

func (s *Session) NumPendingStreamRequests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.streamRequests)
}

func (s *Session) onChromiumConfigNegotiated() error {
	s.connectionMigrationDisabled = s.config().connectionMigrationDisabled.hasReceiveValue
	if s.config().receivedConnectionOptions != nil {
		s.receivedConnectionOptions = append([]uint32{}, s.config().receivedConnectionOptions...)
	}
	return s.onConfigNegotiated()
}

func (s *Session) onChromiumTLSHandshakeComplete() {
	s.runConnectCallback()
	s.onCryptoHandshakeComplete()
	s.onTLSHandshakeComplete()
}

func (s *Session) onNewEncryptionKeyAvailable(level encryptionLevel, encrypter *packetCrypter) error {
	if level == earlyData {
		s.attemptedZeroRTT = true
	}
	if err := s.onSpdyNewEncryptionKeyAvailable(level, encrypter); err != nil {
		return err
	}
	if !s.requireConfirmation && level == earlyData {
		s.runConnectCallback()
	}
	return nil
}

// OnWriteComplete and the posted WriteToNewSocket both resume the
// connection before dispatching the next read or alarm callback.
func (s *Session) onWriteUnblocked(now time.Time) {
	writer := s.writer
	if err := s.writeIfNotBlocked(writer, writer.buffer[:], now); err != nil {
		s.fail(err, s.silent)
		return
	}
	if m := s.migration; m != nil && m.sendPacketAfterMigration {
		m.sendPacketAfterMigration = false
		if !writer.isWriteBlocked() && s.err == nil {
			level := s.framer.getEncryptionLevelToSendApplicationData()
			s.fail(s.sendPingAtLevel(level, writer, writer.buffer[:], now), s.silent)
		}
	}
}

func (s *Session) notifyFactoryOfSessionGoingAway() {
	s.goingAway = true
	s.onSessionGoingAway()
}
