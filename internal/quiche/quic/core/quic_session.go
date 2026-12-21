// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_session.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

import (
	"container/list"
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

// Session is a QUICHE client session bound to one connected datagram
// transport. The host supplies any replacement path and resolves its peer.
// The client network sequence owns the session, its streams and all TLS
// callbacks. Only LocalAddr, RemoteAddr and Done can be queried off it.
type Session struct {
	currentlyWritingStreamID uint32
	numDrainingStreams       int
	quicConnection
	writeBlockedStreams               writeBlockedList
	streamMap                         map[uint32]*Stream
	closedStreams                     []*Stream
	numZombieStreams                  int
	numStaticStreams                  int
	streamsWithPendingRetransmission  common.QuicheLinkedHashMap[uint32, bool]
	flowController                    flowController
	controlFrameManager               controlFrameManager
	isConfigured                      bool
	wasZeroRTTRejected                bool
	livenessTestingInProgress         bool
	numOutgoingDrainingStreams        int
	closedStreamsCleanUpAlarm         quicChromeAlarm
	locallyClosedStreamsHighestOffset map[uint32]uint64
	pendingStreamMap                  common.QuicheLinkedHashMap[uint32, *pendingStream]
	ietfStreamIDManager               uberQuicStreamIDManager

	savedConfig savedConfig

	// QuicSpdySession and QuicChromiumClientSession.
	application                 ClientApplication
	lastReceivedHTTP3GoAwayID   *uint64
	requireConfirmation         bool
	cryptoStream                quicCryptoClientStream
	pool                        *QuicSessionPool
	sessionKey                  SessionKey
	reader                      *chromiumPacketReader
	migration                   *clientMigration
	streamRequests              list.List // StreamRequestQueue
	numTotalStreams             uint
	goingAway                   bool
	handles                     map[SessionHandle]struct{}
	attemptedZeroRTT            bool
	receivedConnectionOptions   []uint32
	connectionMigrationDisabled bool

	// Go datagram transport and completion notifications.
	*SocketAddresses
	cancel        context.CancelFunc
	closeWatchdog *time.Timer
	done          chan struct{}
	onClosed      func()
	events        atomic.Pointer[sessionIO]
}

// Standalone TLS exchanges have no transport session. They use the same
// single version as a new proxy connection.
func (s *Session) version() parsedQuicVersion {
	if s == nil {
		return supportedQuicVersionForProxying
	}
	return s.framer.version
}

func (s *Session) supportedVersions() []parsedQuicVersion {
	if s == nil {
		return []parsedQuicVersion{supportedQuicVersionForProxying}
	}
	return s.framer.supportedVersions[:]
}

func (s *Session) getALPNsToOffer() []string {
	return []string{alpnForVersion(s.version())}
}

const expectedUnidirectionalStaticStreams = 3

// QuicSpdySession calls the QuicSession constructor overload that takes
// datagram_observer. The shorter overload delegates to it.
func (s *Session) constructSession(config *QuicConfig, numExpectedUnidirectionalStaticStreams uint32) {
	s.streamMap = make(map[uint32]*Stream)
	s.flowController = newFlowController(
		s, invalidStreamID, true, 0, config.initialSessionFlowControlWindowBytes.sendValue,
		sessionReceiveWindowLimit, true, nil)
	s.controlFrameManager = newControlFrameManager(s)
	s.locallyClosedStreamsHighestOffset = make(map[uint32]uint64)
	s.ietfStreamIDManager = newUberQuicStreamIDManager(s, 0, numExpectedUnidirectionalStaticStreams,
		config.maxBidirectionalStreams.sendValue,
		config.maxUnidirectionalStreams.sendValue+numExpectedUnidirectionalStaticStreams)
	s.savedConfig = newSavedConfig(*config)
	s.closedStreamsCleanUpAlarm = s.alarmFactory.createAlarm(s.cleanUpClosedStreams)
	s.config().maxUnidirectionalStreams.setSendValue(s.config().maxUnidirectionalStreams.sendValue + numExpectedUnidirectionalStaticStreams)
}

// Initialize binds the connection and HTTP/3 callbacks once the pool has
// registered the session. No reads or TLS callbacks have run at this point.
func (s *Session) Initialize(application ClientApplication) error {
	s.application = application
	s.visitor = s
	s.alarms = newAlarmMultiplexer(&s.quicConnection, s.alarmFactory, s.onAlarm)
	s.pathValidator = newPathValidator(&s.quicConnection)
	s.sentPacketManager.unackedPackets.setSessionNotifier(s)
	s.framer.dataProducer = s
	// The quic_preallocate_unacked_packets flag defaults to zero.
	s.sentPacketManager.unackedPackets.packets.Reserve(defaultUnackedPacketsInitialCapacity)
	s.setFromConfig(s.config())
	if s.err != nil {
		return s.err
	}
	s.createConnectionIDManager()
	return nil
}

// The crypto stream already sees the close through its session's error.
// Notify non-static streams, including those still waiting for ACKs.
func (s *Session) onConnectionClosed() {
	s.performActionOnNonStaticStreams(func(st *Stream) bool {
		st.onConnectionClosed()
		return true
	})
	s.closedStreamsCleanUpAlarm.cancel()
}

// PerformActionOnActiveStreams takes a snapshot. The callback may close or
// create streams, and a zombie stream is only waiting for acknowledgements.
func (s *Session) PerformActionOnActiveStreams(action func(*Stream) bool) {
	var activeStreams []*Stream
	for _, st := range s.streamMap {
		if !st.isStatic && !st.isZombie() {
			activeStreams = append(activeStreams, st)
		}
	}
	for _, st := range activeStreams {
		if !action(st) {
			return
		}
	}
}

func (s *Session) performActionOnNonStaticStreams(action func(*Stream) bool) {
	// The callback can move streams out of the active map.
	var streams []*Stream
	for _, st := range s.streamMap {
		if !st.isStatic {
			streams = append(streams, st)
		}
	}
	for _, st := range streams {
		if !action(st) {
			return
		}
	}
}

func (s *Session) getNextOutgoingBidirectionalStreamID() uint32 {
	return s.ietfStreamIDManager.getNextOutgoingBidirectionalStreamID()
}

func (s *Session) getNextOutgoingUnidirectionalStreamID() uint32 {
	return s.ietfStreamIDManager.getNextOutgoingUnidirectionalStreamID()
}

func (s *Session) canOpenNextOutgoingBidirectionalStream() bool {
	if s.err != nil {
		return false
	}
	if s.livenessTestingInProgress {
		return false
	}
	if !s.ietfStreamIDManager.canOpenNextOutgoingBidirectionalStream() {
		if s.isConfigured {
			s.controlFrameManager.writeOrBufferStreamsBlocked(s.ietfStreamIDManager.maxOutgoingBidirectionalStreams(), false)
			s.signal()
		}
		return false
	}
	if s.maybeTestLiveness(time.Now()) {
		s.livenessTestingInProgress = true
		return false
	}
	return s.err == nil
}

func (s *Session) pendingStreamOnStreamFrame(frame quicFrame, now time.Time) *pendingStream {
	streamID := frame.id
	pending := s.getOrCreatePendingStream(streamID)
	if pending == nil {
		if frame.fin {
			finalByteOffset := frame.offset + uint64(frame.dataLength)
			s.onFinalByteOffsetReceived(streamID, finalByteOffset, now)
		}
		return nil
	}
	pending.onStreamFrame(frame)
	if s.err != nil {
		return nil
	}
	return pending
}

func (s *Session) maybeProcessPendingStream(pending *pendingStream) bool {
	streamID := pending.id
	// The proxy only uses pending streams for incoming unidirectional streams.
	stream := s.application.processReadUnidirectionalPendingStream(pending)
	if stream != nil {
		if stream.pendingDuration != 0 {
			s.stats.numTotalPendingStreams++
		}
		s.pendingStreamMap.Erase(streamID)
		stream.onStreamCreatedFromPendingStream()
		return s.err == nil
	}
	if pending.sequencer.isClosed() {
		s.closePendingStream(streamID)
	}
	return s.err == nil
}

func (s *Session) onStreamFrame(frame quicFrame, now time.Time) {
	streamID := frame.id
	if streamID == invalidStreamID {
		s.closeConnection(qInvalidStreamID, "Received data for an invalid stream", sendConnectionClosePacket)
		return
	}
	if s.shouldProcessFrameByPendingStream(frameStream, streamID) {
		pending := s.pendingStreamOnStreamFrame(frame, now)
		if pending != nil && s.cryptoStream.encryptionEstablished {
			s.maybeProcessPendingStream(pending)
		}
		return
	}
	stream := s.getOrCreateStream(streamID)
	if stream == nil {
		if frame.fin {
			finalByteOffset := frame.offset + uint64(frame.dataLength)
			s.onFinalByteOffsetReceived(streamID, finalByteOffset, now)
		}
		return
	}
	stream.OnStreamFrame(frame)
}

func (s *Session) onCryptoFrame(frame quicFrame) {
	s.cryptoStream.onCryptoFrame(frame)
}

func (s *Session) onPacketDecrypted(_ encryptionLevel) {
	// QuicCryptoClientStream::OnPacketDecrypted is a no-op.
	if s.livenessTestingInProgress {
		s.livenessTestingInProgress = false
		s.onCanCreateNewOutgoingStream(false)
	}
}

func (s *Session) onOneRTTPacketAcknowledged(now time.Time) {
	s.cryptoStream.onHandshakeConfirmed(now)
}

func (s *Session) onStopSendingFrame(frame quicFrame) {
	streamID := frame.id
	if streamID == invalidStreamID {
		s.closeConnection(qInvalidStreamID, "Received STOP_SENDING for an invalid stream", sendConnectionClosePacket)
		return
	}
	if getStreamType(streamID, s.isIncomingStream(streamID)) == readUnidirectional {
		s.closeConnection(qInvalidStreamID, "Received STOP_SENDING for a read-only stream", sendConnectionClosePacket)
		return
	}
	// quic_deliver_stop_sending_to_zombie_streams is enabled.
	stream := s.streamMap[streamID]
	if stream != nil {
		stream.frameHandler().onStopSending(frame.resetStreamError())
		return
	}
	stream = s.getOrCreateStream(streamID)
	if stream == nil {
		return
	}
	stream.frameHandler().onStopSending(frame.resetStreamError())
}

func (s *Session) pendingStreamOnRSTStream(frame quicFrame, now time.Time) {
	streamID := frame.id
	pending := s.getOrCreatePendingStream(streamID)
	if pending == nil {
		s.handleRSTOnValidNonexistentStream(frame, now)
		return
	}
	pending.onRSTStreamFrame(frame)
	s.closePendingStream(streamID)
}

func (s *Session) onRSTStream(frame quicFrame, now time.Time) {
	streamID := frame.id
	if streamID == invalidStreamID {
		s.closeConnection(qInvalidStreamID, "Received data for an invalid stream", sendConnectionClosePacket)
		return
	}
	if getStreamType(streamID, s.isIncomingStream(streamID)) == writeUnidirectional {
		s.closeConnection(qInvalidStreamID, "Received RESET_STREAM for a write-only stream", sendConnectionClosePacket)
		return
	}
	if s.shouldProcessFrameByPendingStream(frameRSTStream, streamID) {
		s.pendingStreamOnRSTStream(frame, now)
		return
	}
	stream := s.getOrCreateStream(streamID)
	if stream == nil {
		s.handleRSTOnValidNonexistentStream(frame, now)
		return
	}
	stream.frameHandler().onStreamReset(frame)
}

// OneRTTKeysAvailable reports the TLS state even when the handshake
// callback opens a stream before returning to the session.
func (s *Session) OneRTTKeysAvailable() bool {
	return s.cryptoStream.oneRTTKeysAvailable()
}

func (s *Session) getHandshakeState() handshakeState {
	return s.cryptoStream.state
}

func (s *Session) onHandshakeDoneReceived(now time.Time) {
	s.cryptoStream.onHandshakeDoneReceived(now)
}

func (s *Session) sendRetireConnectionID(sequenceNumber uint64) {
	if s.err != nil {
		return
	}
	s.controlFrameManager.writeOrBufferRetireConnectionID(sequenceNumber)
}

func (s *Session) onNewTokenReceived(token []byte) {
	s.cryptoStream.OnNewTokenReceived(token)
}

func (s *Session) onWindowUpdateFrame(frame quicFrame) {
	streamID := frame.id
	if streamID == invalidStreamID {
		s.flowController.updateSendWindowOffset(frame.offset)
		return
	}
	if getStreamType(streamID, s.isIncomingStream(streamID)) == readUnidirectional {
		s.closeConnection(qWindowUpdateReceivedOnReadUnidirectionalStream, "WindowUpdateFrame received on READ_UNIDIRECTIONAL stream.", sendConnectionClosePacket)
		return
	}
	stream := s.getOrCreateStream(streamID)
	if stream != nil {
		stream.onWindowUpdateFrame(frame)
	}
}

func (s *Session) onMaxStreamsFrame(frame quicFrame) bool {
	var allowNewStreams bool
	if frame.unidirectional {
		allowNewStreams = s.ietfStreamIDManager.maybeAllowNewOutgoingUnidirectionalStreams(frame.streamCount)
	} else {
		allowNewStreams = s.ietfStreamIDManager.maybeAllowNewOutgoingBidirectionalStreams(frame.streamCount)
	}
	if allowNewStreams {
		s.onCanCreateNewOutgoingStream(frame.unidirectional)
	}
	return true
}

func (s *Session) onStreamsBlockedFrame(frame quicFrame) bool {
	ok, details := s.ietfStreamIDManager.onStreamsBlockedFrame(frame)
	if ok {
		return true
	}
	s.closeConnection(qStreamsBlockedError, details, sendConnectionClosePacket)
	return false
}

func (s *Session) onCanWrite() {
	if s.framer.isProcessingPacket {
		return
	}
	if !s.retransmitLostData() {
		return
	}
	var numWrites int
	if s.flowController.isBlocked() {
		numWrites = s.writeBlockedStreams.numBlockedSpecialStreams()
	} else {
		numWrites = s.writeBlockedStreams.numBlockedStreams()
	}
	if numWrites == 0 && !s.controlFrameManager.willingToWrite() && !s.cryptoStream.hasBufferedCryptoFrames() {
		return
	}
	defer s.ScopedPacketFlusher()()
	cryptoStream := &s.cryptoStream
	if cryptoStream.hasBufferedCryptoFrames() {
		cryptoStream.writeBufferedCryptoFrames()
	}
	if s.err != nil || cryptoStream.hasBufferedCryptoFrames() {
		return
	}
	if s.controlFrameManager.willingToWrite() {
		s.controlFrameManager.onCanWrite()
	}
	if s.getHandshakeState() != handshakeConfirmed && s.inProbeTimeOut {
		return
	}
	for i := 0; i < numWrites; i++ {
		if !(s.writeBlockedStreams.hasWriteBlockedSpecialStream() || s.writeBlockedStreams.hasWriteBlockedDataStreams()) {
			s.closeConnection(qInternalError, "WriteBlockedStream is missing", silentClose)
			return
		}
		if !s.canWriteStreamData(s.flusher.now) {
			return
		}
		s.currentlyWritingStreamID = s.writeBlockedStreams.popFront()
		stream := s.getOrCreateStream(s.currentlyWritingStreamID)
		if stream != nil && !stream.flowController.isBlocked() {
			stream.frameHandler().OnCanWrite()
		}
		s.currentlyWritingStreamID = 0
	}
}

func (s *Session) willingAndAbleToWrite() bool {
	if s.hasPendingHandshake() {
		return true
	}
	if !s.cryptoStream.encryptionEstablished {
		return false
	}
	if s.controlFrameManager.willingToWrite() || !s.streamsWithPendingRetransmission.Empty() {
		return true
	}
	if s.flowController.isBlocked() {
		return false
	}
	return s.writeBlockedStreams.hasWriteBlockedSpecialStream() || s.writeBlockedStreams.hasWriteBlockedDataStreams()
}

func (s *Session) hasPendingHandshake() bool {
	return s.cryptoStream.hasPendingCryptoRetransmission() || s.cryptoStream.hasBufferedCryptoFrames()
}

func (s *Session) getEncryptionLevelToSendApplicationData() encryptionLevel {
	return s.framer.getEncryptionLevelToSendApplicationData()
}

func (s *Session) writevData(id uint32, writeLength, offset uint64, fin bool, typ transmissionType, level encryptionLevel) (uint64, bool) {
	if !s.cryptoStream.encryptionEstablished {
		return 0, false
	}
	s.packetCreator.setTransmissionType(typ)
	defer s.scopedEncryptionLevelContext(level).restore()
	bytesConsumed, finConsumed := s.sendStreamData(id, writeLength, offset, fin)
	if typ == notRetransmission {
		s.writeBlockedStreams.updateBytesForStream(id, uint(bytesConsumed))
	}
	return bytesConsumed, finConsumed
}

func (s *Session) sendCryptoData(level encryptionLevel, writeLength, offset uint64, typ transmissionType) uint64 {
	if !encryptionLevelIsValid(level) || s.framer.encrypter[level] == nil {
		s.closeConnection(qMissingWriteKeys, "Try to send crypto data with missing keys of encryption level: "+level.String(), sendConnectionClosePacket)
		return 0
	}
	s.packetCreator.setTransmissionType(typ)
	defer s.scopedEncryptionLevelContext(level).restore()
	bytesConsumed, gap := s.quicConnection.sendCryptoData(level, writeLength, offset)
	if typ != notRetransmission && !gap.empty() {
		// Retry can merge all lost Initial data into one range. The first
		// packet already retransmitted its suffix as a separate frame.
		s.cryptoStream.substreams[initialData].sendBuffer.onStreamDataRetransmitted(gap.hi, offset+writeLength-gap.hi)
		return gap.lo - offset
	}
	return bytesConsumed
}

func (s *Session) onControlFrameManagerError(errorCode QuicErrorCode, errorDetails string) {
	s.closeConnection(errorCode, errorDetails, sendConnectionClosePacket)
}

func (s *Session) writeControlFrame(frame quicFrame, typ transmissionType) bool {
	if s.err != nil || !s.cryptoStream.encryptionEstablished {
		return false
	}
	s.packetCreator.setTransmissionType(typ)
	defer s.scopedEncryptionLevelContext(s.getEncryptionLevelToSendApplicationData()).restore()
	return s.sendControlFrame(frame)
}

func (s *Session) maybeSendRSTStreamFrame(id uint32, code ResetStreamError, bytesWritten uint64) {
	if s.err != nil {
		return
	}
	if getStreamType(id, s.isIncomingStream(id)) != readUnidirectional {
		s.controlFrameManager.writeOrBufferRSTStream(id, code, bytesWritten)
	}
	s.quicConnection.onStreamReset(id, code.internal)
}

func (s *Session) maybeSendStopSendingFrame(id uint32, code ResetStreamError) {
	if s.err != nil {
		return
	}
	if getStreamType(id, s.isIncomingStream(id)) != writeUnidirectional {
		s.controlFrameManager.writeOrBufferStopSending(code, id)
	}
}

func (s *Session) canSendMaxStreams() bool {
	return s.controlFrameManager.numBufferedMaxStreams() < 2
}

func (s *Session) sendMaxStreams(streamCount uint32, unidirectional bool) {
	if !s.isConfigured {
		return
	}
	s.controlFrameManager.writeOrBufferMaxStreams(streamCount, unidirectional)
}

func (s *Session) sendBlocked(id uint32, byteOffset uint64) {
	s.controlFrameManager.writeOrBufferBlocked(id, byteOffset)
}

func (s *Session) sendWindowUpdate(id uint32, byteOffset uint64) {
	s.controlFrameManager.writeOrBufferWindowUpdate(id, byteOffset)
	// An application read can release window credit outside packet processing.
	if s.controlFrameManager.willingToWrite() {
		s.signal()
	}
}

func (s *Session) onStreamError(errorCode QuicErrorCode, errorDetails string) {
	s.closeConnection(errorCode, errorDetails, sendConnectionClosePacket)
}

func (s *Session) registerStreamPriority(id uint32, isStatic bool, priority HttpStreamPriority) {
	s.writeBlockedStreams.registerStream(id, isStatic, priority)
}

func (s *Session) unregisterStreamPriority(id uint32) {
	s.writeBlockedStreams.unregisterStream(id)
}

func (s *Session) updateStreamPriority(id uint32, priority HttpStreamPriority) {
	s.writeBlockedStreams.updateStreamPriority(id, priority)
}

func (s *Session) activateStream(st *Stream) {
	s.streamMap[st.id] = st
	if st.isStatic {
		s.numStaticStreams++
	}
}

func (s *Session) getNumActiveStreams() int {
	return len(s.streamMap) - s.numDrainingStreams - s.numStaticStreams - s.numZombieStreams
}

func (s *Session) markConnectionLevelWriteBlocked(id uint32) bool {
	stream := s.getOrCreateStream(id)
	s.writeBlockedStreams.addStream(id)
	return stream != nil
}

func (s *Session) shouldYield(st *Stream) bool {
	if st.id == s.currentlyWritingStreamID {
		return false
	}
	return s.writeBlockedStreams.shouldYield(st.id)
}

func (s *Session) canOpenNextOutgoingUnidirectionalStream() bool {
	if s.ietfStreamIDManager.canOpenNextOutgoingUnidirectionalStream() {
		return true
	}
	if s.isConfigured {
		s.controlFrameManager.writeOrBufferStreamsBlocked(s.ietfStreamIDManager.maxOutgoingUnidirectionalStreams(), true)
	}
	return false
}

func (s *Session) getActiveStream(id uint32) *Stream {
	if stream := s.streamMap[id]; stream != nil && !stream.isStatic {
		return stream
	}
	return nil
}

func (s *Session) getOrCreateStream(streamID uint32) *Stream {
	if stream := s.streamMap[streamID]; stream != nil {
		if stream.isZombie() {
			return nil
		}
		return stream
	}
	if s.isClosedStream(streamID) {
		return nil
	}
	if !s.isIncomingStream(streamID) {
		s.handleFrameOnNonexistentOutgoingStream(streamID)
		return nil
	}
	if !s.maybeIncreaseLargestPeerStreamID(streamID) {
		return nil
	}
	return s.createIncomingStream(streamID)
}

func (s *Session) maybeIncreaseLargestPeerStreamID(streamID uint32) bool {
	ok, details := s.ietfStreamIDManager.maybeIncreaseLargestPeerStreamID(streamID)
	if ok {
		return true
	}
	s.closeConnection(qInvalidStreamID, details, sendConnectionClosePacket)
	return false
}

func (s *Session) getOrCreatePendingStream(streamID uint32) *pendingStream {
	if it := s.pendingStreamMap.Find(streamID); it != nil {
		return it.Value()
	}
	if s.isClosedStream(streamID) || !s.maybeIncreaseLargestPeerStreamID(streamID) {
		return nil
	}
	pending := newPendingStream(streamID, s)
	s.pendingStreamMap.Insert(streamID, pending)
	return pending
}

func (s *Session) isClosedStream(id uint32) bool {
	if s.isOpenStream(id) {
		return false
	}
	return !s.ietfStreamIDManager.isAvailableStream(id)
}

func (s *Session) isOpenStream(id uint32) bool {
	if stream := s.streamMap[id]; stream != nil {
		return !stream.isZombie()
	}
	return s.pendingStreamMap.Contains(id)
}

func (s *Session) prepareStreamForDestruction(stream *Stream) {
	s.closedStreams = append(s.closedStreams, stream)
	delete(s.streamMap, stream.id)
}

func (s *Session) cleanUpClosedStreams() {
	for i, st := range s.closedStreams {
		st.frameHandler().destroy()
		s.closedStreams[i] = nil
	}
	s.closedStreams = s.closedStreams[:0]
}

func (s *Session) onStreamClosed(streamID uint32) {
	stream := s.streamMap[streamID]
	if stream == nil {
		return
	}
	if stream.isWaitingForAcks() {
		s.numZombieStreams++
	} else {
		s.prepareStreamForDestruction(stream)
		s.streamsWithPendingRetransmission.Erase(stream.id)
		if !s.closedStreamsCleanUpAlarm.isSet() {
			s.closedStreamsCleanUpAlarm.set(time.Now())
		}
	}
	if !stream.hasReceivedFinalOffset() {
		s.locallyClosedStreamsHighestOffset[streamID] = stream.flowController.highestReceivedByteOffset
		return
	}
	if stream.wasDraining {
		s.numDrainingStreams--
		if !s.isIncomingStream(streamID) {
			s.numOutgoingDrainingStreams--
		}
		return
	}
	if s.err != nil {
		return
	}
	if s.isIncomingStream(streamID) {
		s.ietfStreamIDManager.onStreamClosed(streamID)
	}
}

func (s *Session) maybeCloseZombieStream(id uint32) {
	stream := s.streamMap[id]
	if stream == nil {
		return
	}
	s.numZombieStreams--
	s.prepareStreamForDestruction(stream)
	if !s.closedStreamsCleanUpAlarm.isSet() {
		s.closedStreamsCleanUpAlarm.set(time.Now())
	}
	s.streamsWithPendingRetransmission.Erase(stream.id)
}

func (s *Session) streamDraining(streamID uint32) {
	s.ietfStreamIDManager.onStreamClosed(streamID)
	s.numDrainingStreams++
	if !s.isIncomingStream(streamID) {
		s.numOutgoingDrainingStreams++
	}
}

func (s *Session) closePendingStream(streamID uint32) {
	s.pendingStreamMap.Erase(streamID)
	if s.err == nil {
		s.ietfStreamIDManager.onStreamClosed(streamID)
	}
}

func (s *Session) shouldProcessFrameByPendingStream(typ quicFrameType, id uint32) bool {
	return s.streamMap[id] == nil && s.usesPendingStreamForFrame(typ, id)
}

func (s *Session) isIncomingStream(id uint32) bool {
	return !isOutgoingStreamID(id)
}

func (s *Session) onFinalByteOffsetReceived(streamID uint32, finalByteOffset uint64, now time.Time) {
	previous, ok := s.locallyClosedStreamsHighestOffset[streamID]
	if !ok {
		return
	}
	if finalByteOffset < previous {
		s.closeConnection(qFlowControlFinalSizeChanged, "Invalid final byte offset", sendConnectionClosePacket)
		return
	}
	offsetDiff := finalByteOffset - previous
	if s.flowController.updateHighestReceivedOffset(s.flowController.highestReceivedByteOffset + offsetDiff) {
		if s.flowController.flowControlViolation() {
			s.closeConnection(qFlowControlReceivedTooMuchData, "Connection level flow control violation", sendConnectionClosePacket)
			return
		}
	}
	delete(s.locallyClosedStreamsHighestOffset, streamID)
	s.flowController.addBytesConsumed(offsetDiff, now)
	if s.isIncomingStream(streamID) {
		s.ietfStreamIDManager.onStreamClosed(streamID)
	}
}

func (s *Session) handleFrameOnNonexistentOutgoingStream(streamID uint32) {
	s.closeConnection(qHTTPStreamWrongDirection, "Data for nonexistent stream", sendConnectionClosePacket)
}

func (s *Session) handleRSTOnValidNonexistentStream(frame quicFrame, now time.Time) {
	if s.isClosedStream(frame.id) {
		s.onFinalByteOffsetReceived(frame.id, frame.offset, now)
	}
}

func (s *Session) onNewDecryptionKeyAvailable(level encryptionLevel, decrypter *quicCrypter) bool {
	if s.framer.encrypter[getEncryptionLevelToSendAckOfSpace(getPacketNumberSpace(level))] == nil {
		return false
	}
	s.installDecrypter(level, decrypter)
	return true
}

func (s *Session) onSessionNewEncryptionKeyAvailable(level encryptionLevel, encrypter *quicCrypter) {
	s.setEncrypter(level, encrypter)
	// QuicConnection::SetDefaultEncryptionLevel. The writer uses an
	// explicit level for CRYPTO frames. Preserve the default for application
	// writes when Handshake keys arrive during 0-RTT.
	resetEncryptionLevel := s.cryptoStream.encryptionEstablished && level == handshake
	s.setDefaultEncryptionLevel(level)
	if resetEncryptionLevel {
		s.setDefaultEncryptionLevel(earlyData)
	}
}

func (s *Session) onTLSHandshakeComplete() {
	// The proxy does not advertise FTOE. SetFromConfig updated the
	// connection timeouts when it processed the transport parameters.
	s.stats.handshakeCompletionTime = time.Now()
}

// CONNECT never queues DATAGRAM frames for retransmission.
func (s *Session) onAckNeedsRetransmittableFrame() {
	s.flowController.sendWindowUpdate()
}

func (s *Session) onFrameAcked(frame quicFrame, ackDelayTime time.Duration, receiveTimestamp time.Time, isRetransmission bool) bool {
	if frame.typ == frameCrypto {
		return s.cryptoStream.onCryptoFrameAcked(frame, ackDelayTime)
	}
	if frame.typ != frameStream {
		acked := s.controlFrameManager.onControlFrameAcked(frame)
		if acked && frame.typ == frameMaxStreams {
			s.ietfStreamIDManager.maybeSendMaxStreamsFrame()
		}
		return acked
	}
	newStreamDataAcked := false
	stream := s.streamMap[frame.id]
	if stream != nil {
		var newlyAckedLength uint64
		newStreamDataAcked = stream.onStreamFrameAcked(frame.offset, uint64(frame.dataLength), frame.fin, ackDelayTime, receiveTimestamp, &newlyAckedLength, isRetransmission)
		s.stats.applicationDataAcked += newlyAckedLength
		if !stream.hasPendingRetransmission() {
			s.streamsWithPendingRetransmission.Erase(stream.id)
		}
	}
	return newStreamDataAcked
}

func (s *Session) onFrameLost(frame quicFrame) {
	if frame.typ == frameCrypto {
		s.cryptoStream.onCryptoFrameLost(frame)
		return
	}
	if frame.typ != frameStream {
		s.controlFrameManager.onControlFrameLost(frame)
		return
	}
	stream := s.streamMap[frame.id]
	if stream == nil {
		return
	}
	stream.onStreamFrameLost(frame.offset, uint64(frame.dataLength), frame.fin)
	if stream.hasPendingRetransmission() && !s.streamsWithPendingRetransmission.Contains(frame.id) {
		s.streamsWithPendingRetransmission.Insert(frame.id, true)
	}
}

func (s *Session) retransmitFrames(frames []quicFrame, typ transmissionType, now time.Time) bool {
	if s.writer == nil && !s.packetCreator.flusherAttached {
		return false
	}
	flusher := s.scopedPacketFlusher(nil, now)
	defer flusher.close()
	for _, frame := range frames {
		if frame.typ == frameCrypto {
			if !s.cryptoStream.retransmitData(frame, typ) {
				return false
			}
			continue
		}
		if frame.typ != frameStream {
			if !s.controlFrameManager.retransmitControlFrame(frame, typ) {
				return false
			}
			continue
		}
		stream := s.streamMap[frame.id]
		if stream != nil && !stream.retransmitStreamData(frame.offset, uint64(frame.dataLength), frame.fin, typ) {
			return false
		}
	}
	return true
}

func (s *Session) isFrameOutstanding(frame quicFrame) bool {
	if frame.typ == frameCrypto {
		return s.cryptoStream.isFrameOutstanding(frame.level, frame.offset, uint64(frame.dataLength))
	}
	if frame.typ != frameStream {
		return s.controlFrameManager.isControlFrameOutstanding(frame)
	}
	stream := s.streamMap[frame.id]
	return stream != nil && stream.isStreamFrameOutstanding(frame.offset, uint64(frame.dataLength), frame.fin)
}

func (s *Session) getFlowControlSendWindowSize(id uint32) uint64 {
	stream := s.streamMap[id]
	if stream == nil {
		return ^uint64(0)
	}
	return stream.calculateSendWindowSize()
}

func (s *Session) writeStreamData(id uint32, offset, dataLength uint64, writer *dataWriter) writeStreamDataResult {
	stream := s.streamMap[id]
	if stream == nil {
		return streamMissing
	}
	if stream.writeStreamData(offset, dataLength, writer) {
		return writeSuccess
	}
	return writeFailed
}

func (s *Session) writeCryptoData(level encryptionLevel, offset, dataLength uint64, writer *dataWriter) bool {
	return s.cryptoStream.writeCryptoFrame(level, offset, dataLength, writer)
}

func (s *Session) canWriteStreamData(now time.Time) bool {
	if s.hasQueuedPackets() {
		return false
	}
	if s.hasPendingHandshake() {
		return true
	}
	return s.canWrite(hasRetransmittableData, now)
}

func (s *Session) retransmitLostData() bool {
	defer s.ScopedPacketFlusher()()
	if s.cryptoStream.hasPendingCryptoRetransmission() {
		s.cryptoStream.writePendingCryptoRetransmission()
	}
	if s.controlFrameManager.hasPendingRetransmission() {
		s.controlFrameManager.onCanWrite()
		if s.controlFrameManager.hasPendingRetransmission() {
			return false
		}
	}
	// Extend OnCanWrite's pre-confirmation PTO rule to lost 0-RTT
	// streams. A blocked writer can resume after inProbeTimeOut clears.
	// Keep the stream queued until retransmission has actually finished.
	if !s.streamsWithPendingRetransmission.Empty() && s.getHandshakeState() == handshakeComplete &&
		s.sentPacketManager.pendingTimerTransmissionCount > 0 {
		if s.cryptoStream.hasBufferedCryptoFrames() {
			s.cryptoStream.writeBufferedCryptoFrames()
			return false
		}
		if s.cryptoStream.isWaitingForAcks() {
			return false // Let MaybeSendProbePacket retransmit Finished.
		}
	}
	for !s.streamsWithPendingRetransmission.Empty() {
		if !s.canWriteStreamData(s.flusher.now) {
			break
		}
		id := s.streamsWithPendingRetransmission.Begin().Key()
		stream := s.streamMap[id]
		if stream != nil {
			stream.frameHandler().OnCanWrite()
			if stream.hasPendingRetransmission() {
				break
			} else if !s.streamsWithPendingRetransmission.Empty() && s.streamsWithPendingRetransmission.Begin().Key() == id {
				s.streamsWithPendingRetransmission.PopFront()
			}
		} else {
			s.streamsWithPendingRetransmission.PopFront()
		}
	}
	return s.streamsWithPendingRetransmission.Empty()
}

func (s *Session) neuterUnencryptedData(now time.Time) {
	s.cryptoStream.neuterStreamDataOfEncryptionLevel(initial)
	s.neuterUnencryptedPackets(now)
}

// QuicSession::GetStreamsInfoForLogging. Stream bodies and peer names
// never appear in this diagnostic. The close encoder caps it at 256 bytes.
func (s *Session) getStreamsInfoForLogging(now time.Time) string {
	var sample strings.Builder
	flag := func(v bool) int {
		if v {
			return 1
		}
		return 0
	}
	left := 5
	for _, st := range s.streamMap {
		if st.isStatic {
			continue
		}
		fmt.Fprintf(&sample, "{%d:%s;%d,%d,%d,%d;%d,%d}", st.id, deltaDebuggingValue(now.Sub(st.creationTime)), st.sendBuffer.streamBytesWritten, flag(st.finSent), flag(st.HasBufferedData()), flag(st.finBuffered), st.streamBytesRead, flag(st.finReceived))
		left--
		if left == 0 {
			break
		}
	}
	return fmt.Sprintf("num_active_streams: %d, num_pending_streams: %d, num_outgoing_draining_streams: %d %s", s.getNumActiveStreams(), s.pendingStreamMap.Size(), s.numOutgoingDrainingStreams, sample.String())
}
