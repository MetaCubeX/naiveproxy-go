// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_session.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

import (
	"fmt"
	"strings"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

// quicSession owns the streams, flow control and configuration in
// QuicSession. They share a lifetime distinct from the connection and
// the Chromium handles which can still report the result of a close.
type quicSession struct {
	numDrainingStreams                int
	writeBlockedStreams               writeBlockedList
	streamMap                         map[uint32]*Stream
	numZombieStreams                  int
	numStaticStreams                  int
	streamsWithPendingRetransmission  common.QuicheLinkedHashMap[uint32, bool]
	flowController                    flowController
	controlFrameManager               controlFrameManager
	isConfigured                      bool
	wasZeroRTTRejected                bool
	livenessTestingInProgress         bool
	currentlyWritingStreamID          uint32
	numOutgoingDrainingStreams        int
	closedStreamsCleanUpAlarm         quicChromeAlarm
	closedStreams                     []*Stream
	locallyClosedStreamsHighestOffset map[uint32]uint64
	pendingStreamMap                  common.QuicheLinkedHashMap[uint32, *pendingStream]
	ietfStreamIDManager               uberQuicStreamIDManager

	savedConfig savedConfig
}

// ClientApplication is the virtual dispatch from QuicSession to
// QuicSpdySession on the owning network sequence.
type ClientApplication interface {
	ResumeApplicationState(state []byte) bool
	OnAlpsData(data []byte) string
	OnDatagramReceived(datagram []byte)
	processReadUnidirectionalPendingStream(pending *pendingStream) *Stream
	MaybeBundleOpportunistically()
	SendInitialData()
	cancelStreamCallbacks()
}

func (s *Session) onCanCreateNewOutgoingStream(unidirectional bool) {
	if s.Client != nil {
		s.Client.OnCanCreateNewOutgoingStream(unidirectional)
	}
}

func (s *Session) config() *QuicConfig {
	return s.savedConfig.rawConfig()
}

func (s *Session) supportedVersions() []parsedQuicVersion {
	return s.framer.supportedVersions[:]
}

func (s *Session) version() parsedQuicVersion {
	return s.framer.version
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
		s, getInvalidStreamID(), true, 0, config.initialSessionFlowControlWindowBytes.sendValue,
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
	s.writer.delegate = s
	s.visitor = s
	s.sentPacketManager.unackedPackets.setSessionNotifier(s)
	s.framer.dataProducer = s
	// The quic_preallocate_unacked_packets flag defaults to zero.
	s.sentPacketManager.unackedPackets.packets.Reserve(defaultUnackedPacketsInitialCapacity)
	s.setFromConfig(s.config())
	if !s.connected() {
		return s.err
	}
	s.createConnectionIDManager()
	return nil
}

// QuicSession::~QuicSession cancels the cleanup alarm before its stream
// containers are destroyed. A retained Go stream can still own a body view.
func (s *Session) destroy() {
	s.closedStreamsCleanUpAlarm.permanentCancel()
	s.cleanUpClosedStreams()
	for _, st := range s.streamMap {
		st.frameHandler().destroy()
	}
	for it := s.pendingStreamMap.Begin(); it != nil; it = it.Next() {
		it.Value().releaseTransportState()
	}
	s.quicSession = quicSession{}
}

func (s *Session) pendingStreamOnStreamFrame(frame streamFrame) *pendingStream {
	streamID := frame.streamID
	pending := s.getOrCreatePendingStream(streamID)
	if pending == nil {
		if frame.fin {
			finalByteOffset := frame.offset + uint64(frame.dataLength)
			s.onFinalByteOffsetReceived(streamID, finalByteOffset)
		}
		return nil
	}
	pending.onStreamFrame(frame)
	if !s.connected() {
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
		return s.connected()
	}
	if pending.sequencer.isClosed() {
		s.closePendingStream(streamID)
	}
	return s.connected()
}

func (s *Session) onStreamFrame(frame streamFrame) {
	streamID := frame.streamID
	if streamID == getInvalidStreamID() {
		s.closeConnection(qInvalidStreamID, "Received data for an invalid stream", sendConnectionClosePacket)
		return
	}
	if s.shouldProcessFrameByPendingStream(frameStream, streamID) {
		pending := s.pendingStreamOnStreamFrame(frame)
		if pending != nil && s.IsEncryptionEstablished() {
			s.maybeProcessPendingStream(pending)
		}
		return
	}
	stream := s.getOrCreateStream(streamID)
	if stream == nil {
		if frame.fin {
			finalByteOffset := frame.offset + uint64(frame.dataLength)
			s.onFinalByteOffsetReceived(streamID, finalByteOffset)
		}
		return
	}
	stream.OnStreamFrame(frame)
}

func (s *Session) onCryptoFrame(frame cryptoFrame) {
	s.GetMutableCryptoStream().onCryptoFrame(frame)
}

func (s *Session) onStopSendingFrame(frame stopSendingFrame) {
	streamID := frame.streamID
	if streamID == getInvalidStreamID() {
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
		stream.frameHandler().onStopSending(frame.error())
		return
	}
	stream = s.getOrCreateStream(streamID)
	if stream == nil {
		return
	}
	stream.frameHandler().onStopSending(frame.error())
}

func (s *Session) onPacketDecrypted(_ encryptionLevel) {
	// QuicCryptoClientStream::OnPacketDecrypted is a no-op.
	if s.livenessTestingInProgress {
		s.livenessTestingInProgress = false
		s.onCanCreateNewOutgoingStream(false)
	}
}

func (s *Session) onOneRTTPacketAcknowledged() {
	s.GetMutableCryptoStream().onOneRTTPacketAcknowledged()
}

func (s *Session) onHandshakePacketSent() {
	s.GetMutableCryptoStream().onHandshakePacketSent()
}

func (s *Session) advanceKeysAndCreateCurrentOneRTTDecrypter() *quicCrypter {
	return s.GetMutableCryptoStream().advanceKeysAndCreateCurrentOneRTTDecrypter()
}

func (s *Session) createCurrentOneRTTEncrypter() *quicCrypter {
	return s.GetMutableCryptoStream().createCurrentOneRTTEncrypter()
}

func (s *Session) pendingStreamOnRSTStream(frame rstStreamFrame) {
	streamID := frame.streamID
	pending := s.getOrCreatePendingStream(streamID)
	if pending == nil {
		s.handleRSTOnValidNonexistentStream(frame)
		return
	}
	pending.onRSTStreamFrame(frame)
	s.closePendingStream(streamID)
}

func (s *Session) onRSTStream(frame rstStreamFrame) {
	streamID := frame.streamID
	if streamID == getInvalidStreamID() {
		s.closeConnection(qInvalidStreamID, "Received data for an invalid stream", sendConnectionClosePacket)
		return
	}
	if getStreamType(streamID, s.isIncomingStream(streamID)) == writeUnidirectional {
		s.closeConnection(qInvalidStreamID, "Received RESET_STREAM for a write-only stream", sendConnectionClosePacket)
		return
	}
	if s.shouldProcessFrameByPendingStream(frameRSTStream, streamID) {
		s.pendingStreamOnRSTStream(frame)
		return
	}
	stream := s.getOrCreateStream(streamID)
	if stream == nil {
		s.handleRSTOnValidNonexistentStream(frame)
		return
	}
	stream.frameHandler().onStreamReset(frame)
}

func (s *Session) onHandshakeDoneReceived() {
	s.GetMutableCryptoStream().onHandshakeDoneReceived()
}

func (s *Session) onNewTokenReceived(token []byte) {
	s.GetMutableCryptoStream().OnNewTokenReceived(token)
}

// Notify the crypto stream first, then non-static streams including those
// still waiting for ACKs.
func (s *Session) OnConnectionClosed(frame *ConnectionError) {
	s.GetMutableCryptoStream().onConnectionClosed()
	s.performActionOnNonStaticStreams(func(st *Stream) bool {
		st.onConnectionClosed(frame)
		return true
	})
	s.closedStreamsCleanUpAlarm.cancel()
	s.scheduleClose()
}

func (s *Session) prepareStreamForDestruction(stream *Stream) {
	s.closedStreams = append(s.closedStreams, stream)
	delete(s.streamMap, stream.id)
}

func (s *Session) onWindowUpdateFrame(frame windowUpdateFrame) {
	streamID := frame.streamID
	if streamID == getInvalidStreamID() {
		s.flowController.updateSendWindowOffset(frame.maxData)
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
	if numWrites == 0 && !s.controlFrameManager.willingToWrite() && !s.GetCryptoStream().hasBufferedCryptoFrames() {
		return
	}
	defer s.ScopedPacketFlusher()()
	cryptoStream := s.GetMutableCryptoStream()
	if cryptoStream.hasBufferedCryptoFrames() {
		cryptoStream.writeBufferedCryptoFrames()
	}
	if !s.connected() || cryptoStream.hasBufferedCryptoFrames() {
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
		if !s.canWriteStreamData() {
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
	if !s.IsEncryptionEstablished() {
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

// QuicSession::GetStreamsInfoForLogging. Stream bodies and peer names
// never appear in this diagnostic. The close encoder caps it at 256 bytes.
func (s *Session) getStreamsInfoForLogging() string {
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
		fmt.Fprintf(&sample, "{%d:%s;%d,%d,%d,%d;%d,%d}", st.id, deltaDebuggingValue(s.clock.approximateNow().Sub(st.creationTime)), st.sendBuffer.streamBytesWritten, flag(st.finSent), flag(st.HasBufferedData()), flag(st.finBuffered), st.streamBytesRead, flag(st.finReceived))
		left--
		if left == 0 {
			break
		}
	}
	return fmt.Sprintf("num_active_streams: %d, num_pending_streams: %d, num_outgoing_draining_streams: %d %s", s.GetNumActiveStreams(), s.pendingStreamMap.Size(), s.numOutgoingDrainingStreams, sample.String())
}

func (s *Session) hasPendingHandshake() bool {
	return s.GetCryptoStream().hasPendingCryptoRetransmission() || s.GetCryptoStream().hasBufferedCryptoFrames()
}

func (s *Session) writevData(id uint32, writeLength, offset uint64, fin bool, typ transmissionType, level encryptionLevel) (uint64, bool) {
	if !s.IsEncryptionEstablished() {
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

func (s *Session) sendCryptoData(level encryptionLevel, writeLength, offset uint64, typ transmissionType) (uint64, interval) {
	if !encryptionLevelIsValid(level) || s.framer.encrypter[level] == nil {
		s.closeConnection(qMissingWriteKeys, "Try to send crypto data with missing keys of encryption level: "+level.String(), sendConnectionClosePacket)
		return 0, interval{}
	}
	s.packetCreator.setTransmissionType(typ)
	defer s.scopedEncryptionLevelContext(level).restore()
	return s.quicConnection.sendCryptoData(level, writeLength, offset)
}

func (s *Session) onControlFrameManagerError(errorCode QuicErrorCode, errorDetails string) {
	s.closeConnection(errorCode, errorDetails, sendConnectionClosePacket)
}

func (s *Session) writeControlFrame(frame quicFrame, typ transmissionType) bool {
	if !s.IsEncryptionEstablished() {
		return false
	}
	s.packetCreator.setTransmissionType(typ)
	defer s.scopedEncryptionLevelContext(s.getEncryptionLevelToSendApplicationData()).restore()
	return s.sendControlFrame(frame)
}

func (s *Session) maybeSendRSTStreamFrame(id uint32, code ResetStreamError, bytesWritten uint64) {
	if !s.connected() {
		return
	}
	if getStreamType(id, s.isIncomingStream(id)) != readUnidirectional {
		s.controlFrameManager.writeOrBufferRSTStream(id, code, bytesWritten)
	}
	s.quicConnection.onStreamReset(id, code.internal)
}

func (s *Session) maybeSendStopSendingFrame(id uint32, code ResetStreamError) {
	if !s.connected() {
		return
	}
	if getStreamType(id, s.isIncomingStream(id)) != writeUnidirectional {
		s.controlFrameManager.writeOrBufferStopSending(code, id)
	}
}

func (s *Session) sendBlocked(id uint32, byteOffset uint64) {
	s.controlFrameManager.writeOrBufferBlocked(id, byteOffset)
}

func (s *Session) sendWindowUpdate(id uint32, byteOffset uint64) {
	s.controlFrameManager.writeOrBufferWindowUpdate(id, byteOffset)
}

func (s *Session) onStreamError(errorCode QuicErrorCode, errorDetails string) {
	s.closeConnection(errorCode, errorDetails, sendConnectionClosePacket)
}

func (s *Session) onStreamErrorWithDetails(frame *ConnectionError) {
	s.closeWithError(frame, sendConnectionClosePacket)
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
			s.closedStreamsCleanUpAlarm.set(s.clock.approximateNow())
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
	if !s.connected() {
		return
	}
	if s.isIncomingStream(streamID) {
		s.ietfStreamIDManager.onStreamClosed(streamID)
	}
}

func (s *Session) closePendingStream(streamID uint32) {
	s.pendingStreamMap.Erase(streamID)
	if s.connected() {
		s.ietfStreamIDManager.onStreamClosed(streamID)
	}
}

func (s *Session) shouldProcessFrameByPendingStream(typ quicFrameType, id uint32) bool {
	return s.streamMap[id] == nil && s.usesPendingStreamForFrame(typ, id)
}

func (s *Session) onFinalByteOffsetReceived(streamID uint32, finalByteOffset uint64) {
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
	s.flowController.addBytesConsumed(offsetDiff)
	if s.isIncomingStream(streamID) {
		s.ietfStreamIDManager.onStreamClosed(streamID)
	}
}

func (s *Session) IsEncryptionEstablished() bool {
	return s.GetCryptoStream().encryptionEstablished
}

// OneRTTKeysAvailable reports the TLS state even when the handshake
// callback opens a stream before returning to the session.
func (s *Session) OneRTTKeysAvailable() bool {
	return s.GetCryptoStream().oneRTTKeysAvailable()
}

func (s *Session) handleFrameOnNonexistentOutgoingStream(streamID uint32) {
	s.closeConnection(qHTTPStreamWrongDirection, "Data for nonexistent stream", sendConnectionClosePacket)
}

func (s *Session) handleRSTOnValidNonexistentStream(frame rstStreamFrame) {
	if s.isClosedStream(frame.streamID) {
		s.onFinalByteOffsetReceived(frame.streamID, frame.byteOffset)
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
	resetEncryptionLevel := s.IsEncryptionEstablished() && level == handshake
	s.setDefaultEncryptionLevel(level)
	if resetEncryptionLevel {
		s.setDefaultEncryptionLevel(earlyData)
	}
}

func (s *Session) onTLSHandshakeComplete() {
	// The proxy does not advertise FTOE. SetFromConfig updated the
	// connection timeouts when it processed the transport parameters.
	s.stats.handshakeCompletionTime = s.clock.approximateNow()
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

func (s *Session) ActivateStream(st *Stream) {
	s.streamMap[st.id] = st
	if st.isStatic {
		s.numStaticStreams++
	}
}

func (s *Session) GetNextOutgoingBidirectionalStreamID() uint32 {
	return s.ietfStreamIDManager.getNextOutgoingBidirectionalStreamID()
}

func (s *Session) getNextOutgoingUnidirectionalStreamID() uint32 {
	return s.ietfStreamIDManager.getNextOutgoingUnidirectionalStreamID()
}

func (s *Session) CanOpenNextOutgoingBidirectionalStream() bool {
	if s.livenessTestingInProgress {
		return false
	}
	if !s.ietfStreamIDManager.canOpenNextOutgoingBidirectionalStream() {
		if s.isConfigured {
			s.controlFrameManager.writeOrBufferStreamsBlocked(s.ietfStreamIDManager.maxOutgoingBidirectionalStreams(), false)
		}
		return false
	}
	if s.maybeTestLiveness() {
		s.livenessTestingInProgress = true
		return false
	}
	return true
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

func (s *Session) streamDraining(streamID uint32) {
	s.ietfStreamIDManager.onStreamClosed(streamID)
	s.numDrainingStreams++
	if !s.isIncomingStream(streamID) {
		s.numOutgoingDrainingStreams++
	}
}

func (s *Session) maybeIncreaseLargestPeerStreamID(streamID uint32) bool {
	ok, details := s.ietfStreamIDManager.maybeIncreaseLargestPeerStreamID(streamID)
	if ok {
		return true
	}
	s.closeConnection(qInvalidStreamID, details, sendConnectionClosePacket)
	return false
}

func (s *Session) shouldYield(st *Stream) bool {
	if st.id == s.currentlyWritingStreamID {
		return false
	}
	return s.writeBlockedStreams.shouldYield(st.id)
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

// QuicSpdyClientSessionBase calls DeleteConnection before the base session
// destructor. The connection is embedded at a stable address in Go.
func (s *Session) deleteConnection() {
	if s.framer != nil {
		s.quicConnection.destroy()
	}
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

func (s *Session) GetNumActiveStreams() int {
	return len(s.streamMap) - s.numDrainingStreams - s.numStaticStreams - s.numZombieStreams
}

func (s *Session) markConnectionLevelWriteBlocked(id uint32) bool {
	stream := s.getOrCreateStream(id)
	s.writeBlockedStreams.addStream(id)
	return stream != nil
}

// CONNECT never queues DATAGRAM frames for retransmission.
func (s *Session) onAckNeedsRetransmittableFrame() {
	s.flowController.sendWindowUpdate()
}

func (s *Session) sendRetireConnectionID(sequenceNumber uint64) {
	if !s.connected() {
		return
	}
	s.controlFrameManager.writeOrBufferRetireConnectionID(sequenceNumber)
}

func (s *Session) isIncomingStream(id uint32) bool {
	return !isOutgoingStreamID(id)
}

func (s *Session) maybeCloseZombieStream(id uint32) {
	stream := s.streamMap[id]
	if stream == nil {
		return
	}
	s.numZombieStreams--
	s.prepareStreamForDestruction(stream)
	if !s.closedStreamsCleanUpAlarm.isSet() {
		s.closedStreamsCleanUpAlarm.set(s.clock.approximateNow())
	}
	s.streamsWithPendingRetransmission.Erase(stream.id)
}

func (s *Session) getActiveStream(id uint32) *Stream {
	if stream := s.streamMap[id]; stream != nil && !stream.isStatic {
		return stream
	}
	return nil
}

func (s *Session) onFrameAcked(frame quicFrame, ackDelayTime time.Duration, receiveTimestamp time.Time, isRetransmission bool) bool {
	if frame.typ == frameCrypto {
		return s.GetMutableCryptoStream().onCryptoFrameAcked(*frame.cryptoFrame, ackDelayTime)
	}
	if frame.typ != frameStream {
		acked := s.controlFrameManager.onControlFrameAcked(frame)
		if acked && frame.typ == frameMaxStreams {
			s.ietfStreamIDManager.maybeSendMaxStreamsFrame()
		}
		return acked
	}
	newStreamDataAcked := false
	stream := s.streamMap[frame.streamFrame.streamID]
	if stream != nil {
		var newlyAckedLength uint64
		newStreamDataAcked = stream.onStreamFrameAcked(
			frame.streamFrame.offset, uint64(frame.streamFrame.dataLength), frame.streamFrame.fin,
			ackDelayTime, receiveTimestamp, &newlyAckedLength, isRetransmission)
		s.stats.applicationDataAcked += newlyAckedLength
		if !stream.hasPendingRetransmission() {
			s.streamsWithPendingRetransmission.Erase(stream.id)
		}
	}
	return newStreamDataAcked
}

func (s *Session) onFrameLost(frame quicFrame) {
	if frame.typ == frameCrypto {
		s.GetMutableCryptoStream().onCryptoFrameLost(*frame.cryptoFrame)
		return
	}
	if frame.typ != frameStream {
		s.controlFrameManager.onControlFrameLost(frame)
		return
	}
	stream := s.streamMap[frame.streamFrame.streamID]
	if stream == nil {
		return
	}
	stream.onStreamFrameLost(frame.streamFrame.offset, uint64(frame.streamFrame.dataLength), frame.streamFrame.fin)
	if stream.hasPendingRetransmission() && !s.streamsWithPendingRetransmission.Contains(frame.streamFrame.streamID) {
		s.streamsWithPendingRetransmission.Insert(frame.streamFrame.streamID, true)
	}
}

func (s *Session) retransmitFrames(frames []quicFrame, typ transmissionType) bool {
	flusher := s.scopedPacketFlusher()
	defer flusher.flush()
	for _, frame := range frames {
		if frame.typ == frameCrypto {
			if !s.GetMutableCryptoStream().retransmitData(*frame.cryptoFrame, typ) {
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
		stream := s.streamMap[frame.streamFrame.streamID]
		if stream != nil && !stream.retransmitStreamData(
			frame.streamFrame.offset, uint64(frame.streamFrame.dataLength), frame.streamFrame.fin, typ) {
			return false
		}
	}
	return true
}

func (s *Session) isFrameOutstanding(frame quicFrame) bool {
	if frame.typ == frameCrypto {
		return s.GetCryptoStream().isFrameOutstanding(frame.cryptoFrame.level, frame.cryptoFrame.offset, uint64(frame.cryptoFrame.dataLength))
	}
	if frame.typ != frameStream {
		return s.controlFrameManager.isControlFrameOutstanding(frame)
	}
	stream := s.streamMap[frame.streamFrame.streamID]
	return stream != nil && stream.isStreamFrameOutstanding(frame.streamFrame.offset, uint64(frame.streamFrame.dataLength), frame.streamFrame.fin)
}

func (s *Session) getHandshakeState() handshakeState {
	return s.GetCryptoStream().state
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
	return s.GetMutableCryptoStream().writeCryptoFrame(level, offset, dataLength, writer)
}

func (s *Session) canWriteStreamData() bool {
	if s.hasQueuedPackets() {
		return false
	}
	if s.hasPendingHandshake() {
		return true
	}
	return s.canWrite(hasRetransmittableData)
}

func (s *Session) retransmitLostData() bool {
	defer s.ScopedPacketFlusher()()
	cryptoStream := s.GetMutableCryptoStream()
	if cryptoStream.hasPendingCryptoRetransmission() {
		cryptoStream.writePendingCryptoRetransmission()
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
		if cryptoStream.hasBufferedCryptoFrames() {
			cryptoStream.writeBufferedCryptoFrames()
			return false
		}
		if cryptoStream.isWaitingForAcks() {
			return false // Let MaybeSendProbePacket retransmit Finished.
		}
	}
	for !s.streamsWithPendingRetransmission.Empty() {
		if !s.canWriteStreamData() {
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

func (s *Session) neuterUnencryptedData() {
	s.GetMutableCryptoStream().neuterUnencryptedStreamData()
	s.neuterUnencryptedPackets()
}

func (s *Session) cleanUpClosedStreams() {
	for i, st := range s.closedStreams {
		st.frameHandler().destroy()
		s.closedStreams[i] = nil
	}
	s.closedStreams = s.closedStreams[:0]
}

func (s *Session) onMaxStreamsFrame(frame maxStreamsFrame) bool {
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

func (s *Session) onStreamsBlockedFrame(frame streamsBlockedFrame) bool {
	ok, details := s.ietfStreamIDManager.onStreamsBlockedFrame(frame)
	if ok {
		return true
	}
	s.closeConnection(qStreamsBlockedError, details, sendConnectionClosePacket)
	return false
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

func (s *Session) getEncryptionLevelToSendApplicationData() encryptionLevel {
	return s.framer.getEncryptionLevelToSendApplicationData()
}
