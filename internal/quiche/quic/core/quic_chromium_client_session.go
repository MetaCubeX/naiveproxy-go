// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_session.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// ClientSession receives the Chromium callbacks on the same network
// sequence as the transport. A bare QUICHE session has no Chromium owner.
type ClientSession interface {
	GoAwayReceived() bool
	CreateIncomingReliableStreamImpl(id uint32) *Stream
	OnConnectionClosed(frame *ConnectionError)
	OnCryptoHandshakeComplete()
	OnCanCreateNewOutgoingStream(unidirectional bool)
}

// Session holds the transport side of QuicChromiumClientSession.
// The stream requests, session handles and pool live in net/quic.
// Only the socket addresses and Done can be queried off the client sequence.
type Session struct {
	quicConnection
	quicSession
	application ClientApplication

	Client                      ClientSession
	RequireConfirmation         bool
	cryptoStream                quicCryptoClientStream
	reader                      *chromiumPacketReader
	callback                    func(error)
	taskRunner                  *chromium.SingleThreadTaskRunner
	GoingAway                   bool
	attemptedZeroRTT            bool
	migration                   *clientMigration
	receivedConnectionOptions   []uint32
	connectionMigrationDisabled bool

	// Go datagram transport and completion notifications.
	*SocketAddresses
	closeWatchdog *time.Timer
	done          chan struct{}
	io            sessionIO
}

func (s *Session) AddPacketReader(socket net.Conn) {
	s.reader = newChromiumPacketReader(socket, s)
}

// The host supplies a connected socket. Read its endpoint without a DNS lookup.
func SocketAddress(addr net.Addr) netip.AddrPort {
	if addr == nil {
		return netip.AddrPort{}
	}
	endpoint, _ := netip.ParseAddrPort(addr.String())
	return endpoint
}

func (s *Session) GetMutableCryptoStream() *quicCryptoClientStream {
	return &s.cryptoStream
}

// GetCryptoStream is the read-only accessor in QuicChromiumClientSession.
func (s *Session) GetCryptoStream() *quicCryptoClientStream {
	return &s.cryptoStream
}

// CryptoConnect starts the handshake on the network sequence. Early keys
// can be used synchronously once PrepareZeroRttConfig has returned.
func (s *Session) CryptoConnect(ctx context.Context, callback func(error)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.connected() {
		return s.err
	}
	if s.io.active.Load() {
		return errors.New("quic: handshake already started")
	}

	config := &s.cryptoStream.sslConfig
	if config.RejectUnusableECHConfig && len(config.ECHConfigList) == 0 {
		return base.ERR_STRICT_ECH_REQUIRED
	}

	handshakeCtx := s.startIO()
	if err := s.GetMutableCryptoStream().cryptoConnect(handshakeCtx); err != nil {
		// Keep the detailed QUIC error on the connection. The session
		// attempt observes the net error from CryptoConnect.
		s.closeWithError(err, sendConnectionClosePacket)
		return base.ERR_QUIC_HANDSHAKE_FAILED
	}
	if s.OneRTTKeysAvailable() {
		return nil
	}
	if !s.RequireConfirmation && s.IsEncryptionEstablished() {
		return nil
	}

	s.callback = callback
	s.io.stopWatching = s.taskRunner.WatchCancellation(ctx, s.cancelCryptoConnect)
	return base.ERR_IO_PENDING
}

func (s *Session) shouldCreateIncomingStream(id uint32) bool {
	if !s.connected() {
		return false
	}
	if s.Client != nil && s.Client.GoAwayReceived() {
		return false
	}
	if s.GoingAway {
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
	if !s.shouldCreateIncomingStream(id) || s.Client == nil {
		return nil
	}
	return s.Client.CreateIncomingReliableStreamImpl(id)
}

func (s *Session) onChromiumConfigNegotiated() {
	s.connectionMigrationDisabled = s.config().connectionMigrationDisabled.hasReceiveValue
	if s.config().connectionOptions.receiveValues != nil {
		s.receivedConnectionOptions = append([]uint32{}, s.config().connectionOptions.receiveValues...)
	}
	s.onConfigNegotiated()
}

func (s *Session) onChromiumTLSHandshakeComplete() {
	if callback := s.takeConnectCallback(); callback != nil {
		callback(nil)
	}
	if s.Client != nil {
		s.Client.OnCryptoHandshakeComplete()
	}
	s.onTLSHandshakeComplete()
}

func (s *Session) onNewEncryptionKeyAvailable(level encryptionLevel, encrypter *quicCrypter) {
	if level == earlyData {
		s.attemptedZeroRTT = true
	}
	s.onSpdyNewEncryptionKeyAvailable(level, encrypter)
	// A close during the initial HTTP/3 writes leaves the failure
	// callback pending until the host socket has been released.
	if s.callback != nil && !s.RequireConfirmation && level == earlyData && s.connected() {
		callback := s.takeConnectCallback()
		callback(nil)
	}
}

// OnWriteComplete and the posted WriteToNewSocket both resume the
// connection before dispatching the next read or alarm callback.
func (s *Session) onWriteUnblocked() {
	if !s.connected() {
		return
	}
	s.quicConnection.onCanWrite()
	if m := s.migration; m != nil && m.sendPacketAfterMigration {
		m.sendPacketAfterMigration = false
		if !s.writer.isWriteBlocked() && s.connected() {
			s.sendPing()
		}
	}
}

// StartReading starts the datagram reader. It is safe to
// close the session before transferring the reader to CryptoConnect.
func (s *Session) StartReading() {
	if s.connected() {
		s.reader.startReading()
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

func (s *Session) onPacket(reader *chromiumPacketReader, packet []byte, receiptTime time.Time) bool {
	s.processUDPPacket(reader, packet, receiptTime)
	return s.connected()
}
