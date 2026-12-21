// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_session.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

import (
	"container/list"
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/quic"
)

// Session is a QUICHE client session bound to one connected datagram
// transport. The host supplies any replacement path and resolves its peer.
// The client network sequence owns the session, its streams and all TLS
// callbacks. Only LocalAddr, RemoteAddr and Done can be queried off it.
type Session struct {
	numDrainingStreams int
	quicConnection
	writeBlockedStreams               writeBlockedList
	streamMap                         map[uint32]*Stream
	closedStreams                     []*Stream
	numZombieStreams                  int
	numStaticStreams                  int
	streamsWithPendingRetransmission  quicheLinkedHashMap[uint32, bool]
	flowController                    flowController
	controlFrameManager               controlFrameManager
	isConfigured                      bool
	wasZeroRTTRejected                bool
	livenessTestingInProgress         bool
	numOutgoingDrainingStreams        int
	locallyClosedStreamsHighestOffset map[uint32]uint64
	pendingStreamMap                  quicheLinkedHashMap[uint32, *pendingStream]
	ietfStreamIDManager               uberQuicStreamIDManager

	savedConfig savedConfig

	// QuicSpdySession and QuicChromiumClientSession.
	application                 ClientApplication
	requireConfirmation         bool
	cryptoStream                quicCryptoClientStream
	pool                        *QuicSessionPool
	sessionKey                  quic.SessionKey
	reader                      *chromiumPacketReader
	migration                   *clientMigration
	streamRequests              list.List // StreamRequestQueue
	numTotalStreams             uint
	goingAway                   bool
	handlesClosed               bool
	attemptedZeroRTT            bool
	receivedConnectionOptions   []uint32
	connectionMigrationDisabled bool
	poolActive                  bool

	// Go datagram transport and completion notifications.
	localAddrMu   sync.Mutex // LocalAddr may race with port migration.
	local, remote net.Addr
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
func (s *Session) constructSession(config *quicConfig, numExpectedUnidirectionalStaticStreams uint32) {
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
	s.config().maxUnidirectionalStreams.setSendValue(s.config().maxUnidirectionalStreams.sendValue + numExpectedUnidirectionalStaticStreams)
}

// Initialize binds the connection and HTTP/3 callbacks once the pool has
// registered the session. No reads or TLS callbacks have run at this point.
func (s *Session) Initialize(application ClientApplication) error {
	s.application = application
	s.visitor = s
	s.alarms = newAlarmMultiplexer(&s.quicConnection, s.alarmFactory, s.onAlarm)
	s.sentPacketManager.unackedPackets.setSessionNotifier(s)
	s.framer.dataProducer = s
	// The quic_preallocate_unacked_packets flag defaults to zero.
	s.sentPacketManager.unackedPackets.packets.Reserve(defaultUnackedPacketsInitialCapacity)
	if err := s.setFromConfig(s.config()); err != nil {
		return err
	}
	s.createConnectionIDManager()
	return nil
}

// onConnectionClosed follows QuicSession::OnConnectionClosed after the
// final packet has been serialized. A caller may keep any Stream handle
// alive after Done, so release the transport queues before notifying the owner.
func (s *Session) onConnectionClosed() {
	s.performActionOnNonStaticStreams(func(st *Stream) bool {
		st.onConnectionClosed()
		return true
	})
	// No further alarm will run after the connection closes.
	s.cleanUpClosedStreams()
	s.closedStreams = nil
	for _, st := range s.streamMap {
		st.destroy()
	}
	for it := s.pendingStreamMap.begin(); it != nil; it = it.next {
		it.value.releaseTransportState()
	}
	s.pendingStreamMap = quicheLinkedHashMap[uint32, *pendingStream]{}
	s.application = nil
	s.streamMap, s.locallyClosedStreamsHighestOffset = nil, nil
	s.numDrainingStreams, s.numOutgoingDrainingStreams = 0, 0
	s.numZombieStreams, s.numStaticStreams = 0, 0
	s.streamsWithPendingRetransmission = quicheLinkedHashMap[uint32, bool]{}
	s.ietfStreamIDManager = uberQuicStreamIDManager{}
	s.writeBlockedStreams = writeBlockedList{}
	s.controlFrameManager = controlFrameManager{}
	s.cryptoStream.quicCryptoStream = quicCryptoStream{}
	_ = s.cryptoStream.Close()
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

func (s *Session) pendingStreamOnStreamFrame(frame quicFrame, now time.Time) (*pendingStream, error) {
	streamID := frame.id
	pending, err := s.getOrCreatePendingStream(streamID, frame.typ)
	if err != nil {
		return nil, err
	}
	if pending == nil {
		if frame.fin {
			finalByteOffset := frame.offset + uint64(len(frame.data))
			return nil, s.onFinalByteOffsetReceived(streamID, finalByteOffset, now)
		}
		return nil, nil
	}
	if err := pending.onStreamFrame(frame); err != nil {
		return nil, err
	}
	return pending, nil
}

func (s *Session) maybeProcessPendingStream(pending *pendingStream) error {
	streamID := pending.id
	stream, err := s.processReadUnidirectionalPendingStream(pending)
	if err != nil {
		return err
	}
	if stream != nil {
		if stream.pendingDuration != 0 {
			s.stats.numTotalPendingStreams++
		}
		s.pendingStreamMap.erase(streamID)
		return stream.onStreamCreatedFromPendingStream()
	}
	if pending.sequencer.isClosed() {
		s.closePendingStream(streamID)
	}
	return nil
}

func (s *Session) onStreamFrame(frame quicFrame, now time.Time) error {
	streamID := frame.id
	if streamID == invalidStreamID {
		return newConnectionCloseFrame(qInvalidStreamID, 0, "Received data for an invalid stream", frame.typ)
	}
	if s.shouldProcessFrameByPendingStream(fStream, streamID) {
		pending, err := s.pendingStreamOnStreamFrame(frame, now)
		if pending != nil && s.cryptoStream.encryptionEstablished {
			err = s.maybeProcessPendingStream(pending)
		}
		return err
	}
	stream, err := s.getOrCreateStream(streamID, frame.typ)
	if stream == nil {
		if frame.fin && err == nil {
			finalByteOffset := frame.offset + uint64(len(frame.data))
			err = s.onFinalByteOffsetReceived(streamID, finalByteOffset, now)
		}
		return err
	}
	return stream.onStreamFrame(frame)
}

func (s *Session) onCryptoFrame(frame quicFrame) error {
	return s.cryptoStream.onCryptoFrame(frame)
}

func (s *Session) onPacketDecrypted(_ encryptionLevel) {
	// QuicCryptoClientStream::OnPacketDecrypted is a no-op.
	if s.livenessTestingInProgress {
		s.livenessTestingInProgress = false
		s.probePending = false
		s.onCanCreateNewOutgoingStream(false)
	}
}

func (s *Session) onOneRTTPacketAcknowledged(now time.Time) {
	s.cryptoStream.onHandshakeConfirmed(now)
}

func (s *Session) onStopSendingFrame(frame quicFrame) error {
	streamID := frame.id
	if streamID == invalidStreamID {
		return newConnectionCloseFrame(qInvalidStreamID, 0, "Received STOP_SENDING for an invalid stream", frame.typ)
	}
	if getStreamType(streamID, s.isIncomingStream(streamID)) == readUnidirectional {
		return newConnectionCloseFrame(qInvalidStreamID, 0, "Received STOP_SENDING for a read-only stream", frame.typ)
	}
	// quic_deliver_stop_sending_to_zombie_streams is enabled.
	if stream := s.streamMap[streamID]; stream != nil {
		return stream.dispatchStopSending(frame.resetStreamError())
	}
	stream, err := s.getOrCreateStream(streamID, frame.typ)
	if err != nil || stream == nil {
		return err
	}
	return stream.dispatchStopSending(frame.resetStreamError())
}

func (s *Session) pendingStreamOnRSTStream(frame quicFrame, now time.Time) error {
	streamID := frame.id
	pending, err := s.getOrCreatePendingStream(streamID, frame.typ)
	if err != nil {
		return err
	}
	if pending == nil {
		return s.handleRSTOnValidNonexistentStream(frame, now)
	}
	if err := pending.onRSTStreamFrame(frame); err != nil {
		return err
	}
	s.closePendingStream(streamID)
	return nil
}

func (s *Session) onRSTStream(frame quicFrame, now time.Time) error {
	streamID := frame.id
	if streamID == invalidStreamID {
		return newConnectionCloseFrame(qInvalidStreamID, 0, "Received data for an invalid stream", frame.typ)
	}
	if getStreamType(streamID, s.isIncomingStream(streamID)) == writeUnidirectional {
		return newConnectionCloseFrame(qInvalidStreamID, 0, "Received RESET_STREAM for a write-only stream", frame.typ)
	}
	if s.shouldProcessFrameByPendingStream(fRSTStream, streamID) {
		return s.pendingStreamOnRSTStream(frame, now)
	}
	stream, err := s.getOrCreateStream(streamID, frame.typ)
	if err != nil {
		return err
	}
	if stream == nil {
		return s.handleRSTOnValidNonexistentStream(frame, now)
	}
	return stream.dispatchStreamReset(frame)
}

// OneRTTKeysAvailable reports the TLS state even when the handshake
// callback opens a stream before returning to the session.
func (s *Session) OneRTTKeysAvailable() bool {
	return s.cryptoStream.oneRTTKeysAvailable()
}

func (s *Session) getHandshakeState() handshakeState {
	return s.cryptoStream.state
}

func (s *Session) onHandshakeDoneReceived(now time.Time) error {
	return s.cryptoStream.onHandshakeDoneReceived(now)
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

func (s *Session) onWindowUpdateFrame(frame quicFrame) error {
	streamID := frame.id
	if streamID == invalidStreamID {
		s.flowController.updateSendWindowOffset(frame.offset)
		return nil
	}
	if getStreamType(streamID, s.isIncomingStream(streamID)) == readUnidirectional {
		return newConnectionCloseFrame(qWindowUpdateReceivedOnReadUnidirectionalStream, 0, "WindowUpdateFrame received on READ_UNIDIRECTIONAL stream.", frame.typ)
	}
	stream, err := s.getOrCreateStream(streamID, frame.typ)
	if err != nil || stream == nil {
		return err
	}
	return stream.onWindowUpdateFrame(frame)
}

func (s *Session) onMaxStreamsFrame(frame quicFrame) {
	unidirectional := frame.typ == fMaxStreamsUnidirectional
	var allowNewStreams bool
	if unidirectional {
		allowNewStreams = s.ietfStreamIDManager.maybeAllowNewOutgoingUnidirectionalStreams(frame.streamCount)
	} else {
		allowNewStreams = s.ietfStreamIDManager.maybeAllowNewOutgoingBidirectionalStreams(frame.streamCount)
	}
	if allowNewStreams {
		s.onCanCreateNewOutgoingStream(unidirectional)
	}
}

func (s *Session) onStreamsBlockedFrame(frame quicFrame) error {
	ok, details := s.ietfStreamIDManager.onStreamsBlockedFrame(frame)
	if ok {
		return nil
	}
	return newConnectionCloseFrame(qStreamsBlockedError, 0, details, frame.typ)
}

func (s *Session) onCanWrite(flusher *scopedPacketFlusher) {
	if s.framer.isProcessingPacket {
		return
	}
	if !s.retransmitLostData(flusher) {
		return
	}
	numWrites := s.writeBlockedStreams.numBlockedStreams()
	if s.flowController.isBlocked() {
		numWrites = s.writeBlockedStreams.numBlockedSpecialStreams()
	}
	hasStreamWrites := numWrites != 0 || s.hasStreamWrites()
	if !hasStreamWrites && !s.controlFrameManager.willingToWrite() && !s.cryptoStream.hasBufferedCryptoFrames() {
		return
	}
	cryptoStream := &s.cryptoStream
	if cryptoStream.hasBufferedCryptoFrames() {
		cryptoStream.writeBufferedCryptoFrames(flusher)
	}
	if s.err != nil || cryptoStream.hasBufferedCryptoFrames() {
		return
	}
	if s.controlFrameManager.willingToWrite() {
		if flusher.applicationPacket() == nil {
			return
		}
		bundled := s.flusher.beforeControl != 0 && s.flusher.depth == 0
		if bundled && !s.flushDirectWrites() {
			return
		}
		s.controlFrameManager.onCanWrite()
		if s.err != nil || s.controlFrameManager.hasBufferedFrames() || bundled {
			return
		}
	}
	if s.getHandshakeState() != handshakeConfirmed && s.inProbeTimeOut {
		return
	}
	if !hasStreamWrites {
		return
	}
	if flusher.applicationPacket() == nil || !s.resumeStreamWrites() {
		return
	}
	for i := 0; i < numWrites; i++ {
		if !(s.writeBlockedStreams.hasWriteBlockedSpecialStream() || s.writeBlockedStreams.hasWriteBlockedDataStreams()) {
			s.fail(newConnectionCloseFrame(qInternalError, 0, "WriteBlockedStream is missing", 0), true)
			return
		}
		if !s.canWriteStreamData(flusher.now) {
			return
		}
		streamID := s.writeBlockedStreams.popFront()
		stream, err := s.getOrCreateStream(streamID, 0)
		if err != nil {
			s.fail(err, false)
			return
		}
		if stream != nil && !stream.flowController.isBlocked() {
			s.flusher.active = streamWrite{stream: stream, end: stream.sendBuffer.streamOffset, fin: stream.finBuffered}
			if !s.resumeBlockedStream() {
				return
			}
		}
	}
}

func (s *Session) willingAndAbleToWrite() bool {
	if s.hasPendingHandshake() {
		return true
	}
	if !s.cryptoStream.encryptionEstablished {
		return false
	}
	if s.controlFrameManager.willingToWrite() || !s.streamsWithPendingRetransmission.empty() {
		return true
	}
	if s.flowController.isBlocked() {
		return false
	}
	return s.hasStreamWrites()
}

func (s *Session) hasStreamWrites() bool {
	// In an open Go caller scope the synchronous writes have not returned.
	f := &s.flusher
	if f.depth != 0 {
		return false
	}
	if len(f.direct) != 0 || f.active.stream != nil {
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

func (s *Session) writevData(id uint32, writeLength, offset uint64, fin bool, typ transmissionType, fast *bool) (uint64, bool) {
	if !s.cryptoStream.encryptionEstablished {
		return 0, false
	}
	s.packetCreator.setTransmissionType(typ)
	bytesConsumed, finConsumed := s.sendStreamData(id, writeLength, offset, fin, fast)
	if typ == notRetransmission {
		s.writeBlockedStreams.updateBytesForStream(id, uint(bytesConsumed))
	}
	return bytesConsumed, finConsumed
}

func (s *Session) sendCryptoData(flusher *scopedPacketFlusher, level encryptionLevel, writeLength, offset uint64, typ transmissionType) (bytesConsumed, tailLength uint64) {
	if !encryptionLevelIsValid(level) || s.framer.encrypter[level] == nil {
		s.fail(newConnectionCloseFrame(qMissingWriteKeys, 0, "Try to send crypto data with missing keys of encryption level: "+level.String(), s.framer.currentFrameType), false)
		return 0, 0
	}
	if flusher == nil {
		return 0, 0
	}
	s.packetCreator.setTransmissionType(typ)
	defer s.scopedEncryptionLevelContext(level).restore()
	return s.quicConnection.sendCryptoData(flusher, level, writeLength, offset)
}

func (s *Session) onControlFrameManagerError(errorCode quicErrorCode, errorDetails string) {
	s.fail(newConnectionCloseFrame(errorCode, 0, errorDetails, s.framer.currentFrameType), false)
}

func (s *Session) writeControlFrame(frame quicFrame, typ transmissionType) bool {
	if s.err != nil || !s.cryptoStream.encryptionEstablished {
		return false
	}
	if !s.prepareControlPacket(typ) {
		return false
	}
	p := &s.packetCreator.packet
	level := s.framer.getEncryptionLevelToSendApplicationData()
	if p.encryptionLevel != level {
		return false
	}
	s.packetCreator.setTransmissionType(typ)
	return s.sendControlFrame(frame)
}

func (s *Session) maybeSendRSTStreamFrame(id uint32, code resetStreamError, bytesWritten uint64) {
	if s.err != nil {
		return
	}
	if getStreamType(id, s.isIncomingStream(id)) != readUnidirectional {
		s.controlFrameManager.writeOrBufferRSTStream(id, code, bytesWritten)
	}
	s.quicConnection.onStreamReset(id, code.internal)
}

func (s *Session) maybeSendStopSendingFrame(id uint32, code resetStreamError) {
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
	stream, err := s.getOrCreateStream(id, 0)
	if err != nil {
		s.fail(err, false)
	}
	s.writeBlockedStreams.addStream(id)
	return stream != nil
}

// The current stream is held across packets while ConsumeData continues.
// Outside OnCanWrite QUICHE resets currently_writing_stream_id_ to zero.
func (s *Session) shouldYield(st *Stream) bool {
	var currentlyWritingStreamID uint32
	if active := s.flusher.active.stream; active != nil {
		currentlyWritingStreamID = active.id
	}
	if st.id == currentlyWritingStreamID {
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

func (s *Session) getOrCreateStream(streamID uint32, frameType uint64) (*Stream, error) {
	if stream := s.streamMap[streamID]; stream != nil {
		if stream.isZombie() {
			return nil, nil
		}
		return stream, nil
	}
	if s.isClosedStream(streamID) {
		return nil, nil
	}
	if !s.isIncomingStream(streamID) {
		return nil, s.handleFrameOnNonexistentOutgoingStream(frameType)
	}
	if err := s.maybeIncreaseLargestPeerStreamID(streamID, frameType); err != nil {
		return nil, err
	}
	return s.createIncomingStream(streamID)
}

func (s *Session) maybeIncreaseLargestPeerStreamID(streamID uint32, frameType uint64) error {
	ok, details := s.ietfStreamIDManager.maybeIncreaseLargestPeerStreamID(streamID)
	if ok {
		return nil
	}
	return newConnectionCloseFrame(qInvalidStreamID, 0, details, frameType)
}

func (s *Session) getOrCreatePendingStream(streamID uint32, frameType uint64) (*pendingStream, error) {
	if it := s.pendingStreamMap.find(streamID); it != nil {
		return it.value, nil
	}
	if s.isClosedStream(streamID) {
		return nil, nil
	}
	if err := s.maybeIncreaseLargestPeerStreamID(streamID, frameType); err != nil {
		return nil, err
	}
	pending := newPendingStream(streamID, s)
	s.pendingStreamMap.insert(streamID, pending)
	return pending, nil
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
	return s.pendingStreamMap.contains(id)
}

func (s *Session) prepareStreamForDestruction(stream *Stream) {
	s.closedStreams = append(s.closedStreams, stream)
	delete(s.streamMap, stream.id)
}

func (s *Session) cleanUpClosedStreams() {
	for i, st := range s.closedStreams {
		st.destroy()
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
		s.removeFromPendingRetransmission(stream)
		if len(s.closedStreams) == 1 {
			s.signal()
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
	if len(s.closedStreams) == 1 {
		s.signal()
	}
	s.removeFromPendingRetransmission(stream)
}

func (s *Session) streamDraining(stream *Stream) {
	s.ietfStreamIDManager.onStreamClosed(stream.id)
	s.numDrainingStreams++
	if !s.isIncomingStream(stream.id) {
		s.numOutgoingDrainingStreams++
	}
	stream.wasDraining = true
}

func (s *Session) closePendingStream(streamID uint32) {
	s.pendingStreamMap.erase(streamID)
	if s.err == nil {
		s.ietfStreamIDManager.onStreamClosed(streamID)
	}
}

func (s *Session) shouldProcessFrameByPendingStream(typ uint64, id uint32) bool {
	return s.streamMap[id] == nil && s.usesPendingStreamForFrame(typ, id)
}

func (s *Session) isIncomingStream(id uint32) bool {
	return !isOutgoingStreamID(id)
}

func (s *Session) onFinalByteOffsetReceived(id uint32, offset uint64, now time.Time) error {
	previous, ok := s.locallyClosedStreamsHighestOffset[id]
	if !ok {
		return nil
	}
	if offset < previous {
		return newConnectionCloseFrame(qFlowControlFinalSizeChanged, 0, "Invalid final byte offset", fStream)
	}
	diff := offset - previous
	if s.flowController.updateHighestReceivedOffset(s.flowController.highestReceivedByteOffset + diff) {
		if s.flowController.flowControlViolation() {
			return newConnectionCloseFrame(qFlowControlReceivedTooMuchData, 0, "Connection level flow control violation", fStream)
		}
	}
	delete(s.locallyClosedStreamsHighestOffset, id)
	s.flowController.addBytesConsumed(diff, now)
	if s.isIncomingStream(id) {
		s.ietfStreamIDManager.onStreamClosed(id)
	}
	return s.err
}

func (s *Session) handleFrameOnNonexistentOutgoingStream(frameType uint64) error {
	return newConnectionCloseFrame(qHTTPStreamWrongDirection, 0, "Data for nonexistent stream", frameType)
}

func (s *Session) handleRSTOnValidNonexistentStream(frame quicFrame, now time.Time) error {
	if s.isClosedStream(frame.id) {
		return s.onFinalByteOffsetReceived(frame.id, frame.offset, now)
	}
	return nil
}

func (s *Session) onNewDecryptionKeyAvailable(level encryptionLevel, decrypter *packetCrypter) error {
	if s.framer.encrypter[getEncryptionLevelToSendAckOfSpace(getPacketNumberSpace(level))] == nil {
		return newConnectionCloseFrame(qInternalError, 0, "Missing encrypter for ACK packet number space.", 0)
	}
	s.installDecrypter(level, decrypter)
	return nil
}

func (s *Session) onSessionNewEncryptionKeyAvailable(level encryptionLevel, encrypter *packetCrypter) {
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

func (s *Session) onFrameAcked(level encryptionLevel, frame frameRecord, ackDelayTime time.Duration, receiveTimestamp time.Time, isRetransmission bool) bool {
	if frame.typ == fCrypto {
		return s.cryptoStream.onCryptoFrameAcked(level, frame, ackDelayTime)
	}
	if frame.typ != fStream {
		acked := s.controlFrameManager.onControlFrameAcked(frame)
		if acked && (frame.typ == fMaxStreamsBidirectional || frame.typ == fMaxStreamsUnidirectional) {
			s.ietfStreamIDManager.maybeSendMaxStreamsFrame()
		}
		return acked
	}
	newStreamDataAcked := false
	stream := s.streamMap[frame.id]
	if stream != nil {
		var newlyAckedLength uint64
		newStreamDataAcked = stream.onStreamFrameAcked(frame.offset, frame.length, frame.fin, ackDelayTime, receiveTimestamp, &newlyAckedLength, isRetransmission)
		s.stats.applicationDataAcked += newlyAckedLength
		if !stream.hasPendingRetransmission() {
			s.removeFromPendingRetransmission(stream)
		}
	}
	return newStreamDataAcked
}

func (s *Session) onFrameLost(level encryptionLevel, frame frameRecord) {
	if frame.typ == fCrypto {
		s.cryptoStream.onCryptoFrameLost(level, frame)
		return
	}
	if frame.typ != fStream {
		s.controlFrameManager.onControlFrameLost(frame.controlID)
		return
	}
	stream := s.streamMap[frame.id]
	if stream == nil {
		return
	}
	stream.onStreamFrameLost(frame)
	if stream.hasPendingRetransmission() && !s.streamsWithPendingRetransmission.contains(frame.id) {
		s.streamsWithPendingRetransmission.insert(frame.id, true)
	}
}

func (s *Session) removeFromPendingRetransmission(stream *Stream) {
	id := stream.id
	if head := s.streamsWithPendingRetransmission.begin(); head != nil && head.key == id {
		// A suspended fast-path write belongs only to the current head.
		s.flusher.lossFast = false
	}
	s.streamsWithPendingRetransmission.erase(id)
}

func (s *Session) retransmitFrames(level encryptionLevel, frames []frameRecord, typ transmissionType, now time.Time) (ok bool) {
	if s.writer == nil && !s.packetCreator.flusherAttached {
		return false
	}
	flusher := s.scopedPacketFlusher(nil, now)
	defer func() {
		if err := flusher.submit(); err != nil {
			s.fail(err, false)
			ok = false
		}
	}()
	for _, frame := range frames {
		if frame.typ == fCrypto {
			if !s.cryptoStream.retransmitData(&flusher, level, frame, typ) {
				return false
			}
			continue
		}
		if frame.typ != fStream {
			if !s.controlFrameManager.retransmitControlFrame(frame, typ) {
				return false
			}
			continue
		}
		stream := s.streamMap[frame.id]
		if stream != nil && !stream.retransmitStreamData(&flusher, frame, typ) {
			return false
		}
	}
	return true
}

func (s *Session) isFrameOutstanding(level encryptionLevel, frame frameRecord) bool {
	if frame.typ == fCrypto {
		return s.cryptoStream.isFrameOutstanding(level, frame.offset, frame.length)
	}
	if frame.typ != fStream {
		return s.controlFrameManager.isControlFrameOutstanding(frame.controlID)
	}
	stream := s.streamMap[frame.id]
	return stream != nil && stream.isStreamFrameOutstanding(frame.offset, frame.length, frame.fin)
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
	if !s.bufferedPackets.Empty() {
		return false
	}
	if s.hasPendingHandshake() {
		return true
	}
	return s.canWrite(hasRetransmittableData, now)
}

func (s *Session) retransmitLostData(flusher *scopedPacketFlusher) bool {
	if s.cryptoStream.hasPendingCryptoRetransmission() {
		s.cryptoStream.writePendingCryptoRetransmission(flusher)
		if s.cryptoStream.hasPendingCryptoRetransmission() {
			return false
		}
	}
	if s.controlFrameManager.hasPendingRetransmission() {
		s.controlFrameManager.onCanWrite()
		if s.controlFrameManager.hasPendingRetransmission() {
			return false
		}
	}
	for !s.streamsWithPendingRetransmission.empty() {
		if !s.canWriteStreamData(flusher.now) || flusher.applicationPacket() == nil {
			break
		}
		id := s.streamsWithPendingRetransmission.begin().key
		stream := s.streamMap[id]
		if stream != nil {
			// A PTO may already have retransmitted the lost range.
			ready := !stream.hasPendingRetransmission() || stream.onCanWrite()
			if stream.hasPendingRetransmission() {
				break
			} else if !s.streamsWithPendingRetransmission.empty() && s.streamsWithPendingRetransmission.begin().key == id {
				s.flusher.lossFast = false
				s.streamsWithPendingRetransmission.popFront()
			}
			if !ready {
				return false
			}
		} else {
			s.flusher.lossFast = false
			s.streamsWithPendingRetransmission.popFront()
		}
	}
	return s.streamsWithPendingRetransmission.empty()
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
	return fmt.Sprintf("num_active_streams: %d, num_pending_streams: %d, num_outgoing_draining_streams: %d %s", s.getNumActiveStreams(), s.pendingStreamMap.size(), s.numOutgoingDrainingStreams, sample.String())
}
