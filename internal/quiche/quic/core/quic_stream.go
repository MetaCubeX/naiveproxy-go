// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_stream.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"fmt"
	"time"
)

// Stream exposes the read/write sides of one IETF QUIC stream. The session
// mutex synchronizes it with packet processing. Waiting writers do not hold
// that mutex and cannot obstruct delivery of peer flow control updates.
type Stream struct {
	sequencer       streamSequencer
	session         *Session
	priority        HttpStreamPriority
	streamBytesRead uint64
	streamError     resetStreamError
	id              uint32
	connectionError quicErrorCode
	flowController  flowController
	sendBuffer      streamSendBufferInlining
	creationTime    time.Time
	pendingDuration time.Duration
	typ             streamType

	readSideClosed                  bool
	writeSideClosed                 bool
	writeSideDataRecvdStateNotified bool
	finBuffered                     bool
	finSent                         bool
	finOutstanding                  bool
	finLost                         bool
	finReceived                     bool
	rstSent                         bool
	rstReceived                     bool
	stopSendingSent                 bool
	isStatic                        bool
	wasDraining                     bool

	// QuicSpdyStream and the HTTP/3 static stream subtype.
	ackListener                streamAckListener
	unackedFrameHeadersOffsets intervalSet
	staticType                 uint64

	// The Go write continuation and the stream handle.
	directWrite     bool
	onDataAvailable func() error
	proxyHandle     bool
	writeCallback   writeCallbackState
	streamIO
}

// The outbound only negotiates IETF QUIC. A missing peer limit defaults to zero.
// This client leaves all three directional overrides unset.
func getInitialStreamFlowControlWindowToSend(session *Session, streamID uint32) uint64 {
	if !isBidirectionalStreamID(streamID) {
		return session.savedConfig.getInitialMaxStreamDataBytesUnidirectionalToSend()
	}
	if isOutgoingStreamID(streamID) {
		return session.savedConfig.getInitialMaxStreamDataBytesOutgoingBidirectionalToSend()
	}
	return session.savedConfig.getInitialMaxStreamDataBytesIncomingBidirectionalToSend()
}

func getReceivedFlowControlWindow(session *Session, streamID uint32) uint64 {
	if !isBidirectionalStreamID(streamID) {
		if session.savedConfig.hasReceivedInitialMaxStreamDataBytesUnidirectional() {
			return session.savedConfig.receivedInitialMaxStreamDataBytesUnidirectional()
		}
		return 0
	}

	if isOutgoingStreamID(streamID) {
		if session.savedConfig.hasReceivedInitialMaxStreamDataBytesOutgoingBidirectional() {
			return session.savedConfig.receivedInitialMaxStreamDataBytesOutgoingBidirectional()
		}
		return 0
	}

	if session.savedConfig.hasReceivedInitialMaxStreamDataBytesIncomingBidirectional() {
		return session.savedConfig.receivedInitialMaxStreamDataBytesIncomingBidirectional()
	}
	return 0
}

// FlowController in quic_stream.cc. CRYPTO has a separate sequencer.
func streamFlowController(id uint32, session *Session) flowController {
	return newFlowController(
		session, id, false,
		getReceivedFlowControlWindow(session, id),
		getInitialStreamFlowControlWindowToSend(session, id),
		streamReceiveWindowLimit,
		session.flowController.autoTuneReceiveWindow,
		&session.flowController)
}

// PendingStream and QuicStream use the same backing storage. Promotion
// keeps the sequencer, flow controller and stream ID without copying a lock.
type pendingStream struct{ Stream }

func newPendingStream(id uint32, session *Session) *pendingStream {
	pending := &pendingStream{}
	pending.id = id
	pending.session = session
	pending.typ = getStreamType(id, true)
	pending.flowController = streamFlowController(id, session)
	pending.sequencer = newStreamSequencer()
	pending.creationTime = time.Now()
	return pending
}

func (pending *pendingStream) onStreamFrame(frame quicFrame) error {
	isStreamTooLong := frame.offset > maxStreamLength || maxStreamLength-frame.offset < uint64(len(frame.data))
	if isStreamTooLong {
		return newConnectionCloseFrame(qStreamLengthOverflow, 0, "Peer sends more data than allowed on this stream.", fStream)
	}
	if frame.offset+uint64(len(frame.data)) > pending.sequencer.closeOffset {
		return newConnectionCloseFrame(qStreamDataBeyondCloseOffset, 0, fmt.Sprintf("Stream %d received data with offset: %d, which is beyond close offset: %d", pending.id, frame.offset+uint64(len(frame.data)), pending.sequencer.closeOffset), fStream)
	}
	if frame.fin {
		pending.finReceived = true
	}
	framePayloadSize := uint64(len(frame.data))
	pending.streamBytesRead += framePayloadSize
	if framePayloadSize > 0 && pending.maybeIncreaseHighestReceivedOffset(frame.offset+framePayloadSize) {
		if pending.flowController.flowControlViolation() || pending.session.flowController.flowControlViolation() {
			return newConnectionCloseFrame(qFlowControlReceivedTooMuchData, 0, "Flow control violation after increasing offset", fStream)
		}
	}
	flushed, _, err := pending.sequencer.onStreamFrame(frame)
	if err != nil {
		return err
	}
	if flushed != 0 {
		pending.addBytesConsumed(flushed, time.Now())
	}
	return nil
}

func (pending *pendingStream) onRSTStreamFrame(frame quicFrame) error {
	if frame.offset > maxStreamLength {
		return newConnectionCloseFrame(qStreamLengthOverflow, 0, "Reset frame stream offset overflow.", fRSTStream)
	}
	if pending.sequencer.closeOffset != ^uint64(0) && frame.offset != pending.sequencer.closeOffset {
		return newConnectionCloseFrame(qStreamMultipleOffset, 0, fmt.Sprintf("Stream %d received new final offset: %d, which is different from close offset: %d", pending.id, frame.offset, pending.sequencer.closeOffset), fRSTStream)
	}
	pending.maybeIncreaseHighestReceivedOffset(frame.offset)
	if pending.flowController.flowControlViolation() || pending.session.flowController.flowControlViolation() {
		return newConnectionCloseFrame(qFlowControlReceivedTooMuchData, 0, "Flow control violation after increasing offset", fRSTStream)
	}
	return nil
}

func (pending *pendingStream) markConsumed(numBytes uint64) {
	if pending.sequencer.markConsumed(numBytes) {
		pending.addBytesConsumed(numBytes, time.Now())
	}
}

func (pending *pendingStream) stopReading() {
	pending.addBytesConsumed(pending.sequencer.stopReading(), time.Now())
}

// Move the pending sequencer and flow controller in place. The HTTP/3
// stream decoder already holds this Go address when the type is known.
func newStreamFromPending(pending *pendingStream, isStatic bool) *Stream {
	st := &pending.Stream
	// ApproximateNow returns monotonic microsecond ticks. Sample each
	// endpoint at that precision before subtracting the creation time.
	start := st.session.start
	elapsed := time.Since(start).Microseconds() - pending.creationTime.Sub(start).Microseconds()
	st.initializeStream(isStatic, microseconds(elapsed))
	return st
}

func newStream(id uint32, session *Session, isStatic bool) *Stream {
	st := &Stream{
		id:             id,
		session:        session,
		sequencer:      newStreamSequencer(),
		flowController: streamFlowController(id, session),
	}
	st.initializeStream(isStatic, 0)
	return st
}

func (st *Stream) initializeStream(isStatic bool, pendingDuration time.Duration) {
	st.streamError = noResetError()
	st.creationTime = time.Now()
	st.pendingDuration = pendingDuration
	st.typ = getStreamType(st.id, st.session.isIncomingStream(st.id))
	st.isStatic = isStatic
	st.priority = HttpStreamPriority{DefaultUrgency, DefaultIncremental}
	if st.typ == writeUnidirectional {
		st.finReceived = true
		st.closeReadSide()
	} else if st.typ == readUnidirectional {
		st.finSent = true
		st.closeWriteSide()
	}
	st.session.registerStreamPriority(st.id, isStatic, st.priority)
}

func (st *Stream) ID() uint64 { return uint64(st.id) }

// SetPriority updates the stream before invoking QuicSpdyStream's virtual
// hook. The control stream can reenter the transport. The HTTP/3 caller
// serializes priority changes while the session lock is released.
func (st *Stream) SetPriority(priority HttpStreamPriority, maybeSendPriorityUpdateFrame func(HttpStreamPriority) error) error {
	s := st.session
	s.mu.Lock()
	st.priority = priority

	var err error
	if maybeSendPriorityUpdateFrame != nil {
		s.mu.Unlock()
		err = maybeSendPriorityUpdateFrame(priority)
		s.mu.Lock()
	}

	s.updateStreamPriority(st.id, priority)
	s.mu.Unlock()
	return err
}

func (st *Stream) destroy() {
	st.session.unregisterStreamPriority(st.id)
	st.releaseTransportState()
}

func (st *Stream) onStreamFrame(f quicFrame) error {
	if f.fin && st.isStatic {
		return newConnectionCloseFrame(qInvalidStreamID, 0, "Attempt to close a static stream", fStream)
	}
	if st.typ == writeUnidirectional {
		return newConnectionCloseFrame(qDataReceivedOnWriteUnidirectionalStream, 0, "Data received on write unidirectional stream", fStream)
	}
	length := uint64(len(f.data))
	if f.offset > maxStreamLength || maxStreamLength-f.offset < length {
		return newConnectionCloseFrame(qStreamLengthOverflow, 0, fmt.Sprintf("Peer sends more data than allowed on stream %d. frame: offset = %d, length = %d. %s", st.id, f.offset, length, st.sequencer.debugString()), fStream)
	}
	end := f.offset + length
	if end > st.sequencer.closeOffset {
		return newConnectionCloseFrame(qStreamDataBeyondCloseOffset, 0, fmt.Sprintf("Stream %d received data with offset: %d, which is beyond close offset: %d", st.id, end, st.sequencer.closeOffset), fStream)
	}
	if f.fin && !st.finReceived {
		st.finReceived = true
		// Incoming unidirectional streams stay pending until their type is read.
		if st.finSent {
			st.session.streamDraining(st)
		}
	}
	if st.readSideClosed {
		return nil
	}
	st.streamBytesRead += length
	if length > 0 && st.maybeIncreaseHighestReceivedOffset(end) {
		if st.flowController.flowControlViolation() || st.session.flowController.flowControlViolation() {
			return newConnectionCloseFrame(qFlowControlReceivedTooMuchData, 0, "Flow control violation after increasing offset", fStream)
		}
	}

	flushed, dataAvailable, err := st.sequencer.onStreamFrame(f)
	if err != nil {
		return err
	}
	if st.sequencer.ignoreReadData {
		if flushed != 0 {
			st.addBytesConsumed(flushed, time.Now())
		}
		if st.sequencer.isClosed() {
			st.closeReadSide()
		}
		return nil
	}
	// A reader may be waiting for FIN with unconsumed views.
	bufferedFIN := f.fin && st.pendingConsumed != 0 && st.sequencer.numBytesConsumed()+st.pendingConsumed == st.sequencer.closeOffset
	if dataAvailable && st.onDataAvailable != nil {
		return st.notifyDataAvailable()
	}
	if dataAvailable || bufferedFIN {
		signalChannel(&st.readReady)
	}
	return nil
}

func (st *Stream) onStopSending(code resetStreamError) error {
	if st.writeSideClosed && !st.isWaitingForAcks() {
		return nil
	}
	if st.isStatic {
		if st.staticType == 0 {
			return newConnectionCloseFrame(qHTTPClosedCriticalStream, 0, "STOP_SENDING received for send control stream", fStopSending)
		}
		return newConnectionCloseFrame(qHTTPClosedCriticalStream, 0, "STOP_SENDING received for QPACK send stream", fStopSending)
	}
	st.streamError = code
	notifyClose := st.readSideClosed && !st.writeSideClosed
	st.session.flusher.bundleControl = st.session.maybeBundleOpportunistically
	st.maybeSendRSTStream(code, true)
	st.session.flusher.bundleControl = nil
	if st.session.err != nil {
		return st.session.err
	}
	if st.readSideClosed && st.writeSideClosed && !st.isWaitingForAcks() {
		st.session.maybeCloseZombieStream(st.id)
	}
	// QuicChromiumClientStream::OnClose notifies its handle only when
	// both directions have closed. If RESET_STREAM came first the
	// decoder needs another callback to complete pending header/body reads.
	if notifyClose && st.writeSideClosed && st.onDataAvailable != nil {
		return st.notifyDataAvailable()
	}
	return nil
}

func (st *Stream) onStreamReset(f quicFrame) error {
	if st.isStatic {
		if st.staticType == 0 {
			return newConnectionCloseFrame(qHTTPClosedCriticalStream, 0, "RESET_STREAM received for receive control stream", fRSTStream)
		}
		return newConnectionCloseFrame(qHTTPClosedCriticalStream, 0, "RESET_STREAM received for QPACK receive stream", fRSTStream)
	}
	// QuicSpdyStream::OnStreamReset runs for every frame, before the
	// base class checks its final offset. A later STOP_SENDING may
	// repeat the read notification, but is not another reset frame.
	s := st.session
	if app := s.application; app != nil {
		s.mu.Unlock()
		app.OnStreamReset(st)
		s.mu.Lock()
		if s.err != nil {
			return s.err
		}
	}

	st.rstReceived = true
	if f.offset > maxStreamLength {
		return newConnectionCloseFrame(qStreamLengthOverflow, 0, "Reset frame stream offset overflow.", fRSTStream)
	}
	if st.sequencer.closeOffset != ^uint64(0) && st.sequencer.closeOffset != f.offset {
		return newConnectionCloseFrame(qStreamMultipleOffset, 0, fmt.Sprintf("Stream %d received new final offset: %d, which is different from close offset: %d", st.id, f.offset, st.sequencer.closeOffset), fRSTStream)
	}
	st.maybeIncreaseHighestReceivedOffset(f.offset)
	if st.flowController.flowControlViolation() || st.session.flowController.flowControlViolation() {
		return newConnectionCloseFrame(qFlowControlReceivedTooMuchData, 0, "Flow control violation after increasing offset", fRSTStream)
	}

	st.streamError = f.resetStreamError()
	st.readErr = &StreamError{ID: st.ID(), Code: f.value, Remote: true}
	st.notifyReadReset()
	s.flusher.bundleControl = s.maybeBundleOpportunistically
	st.closeReadSide()
	s.flusher.bundleControl = nil
	if st.onDataAvailable != nil && s.err == nil {
		return st.notifyDataAvailable()
	}
	return s.err
}

func (st *Stream) onConnectionClosed() {
	if !st.readSideClosed || !st.writeSideClosed {
		if frame, ok := st.session.err.(*ConnectionError); ok && frame.internal != qNoError {
			st.streamError = resetErrorFromInternal(rStreamConnectionError)
			st.connectionError = frame.internal
		}
		if !st.writeSideClosed {
			st.writeErr = st.session.err
		}
		// A FIN whose payload is still buffered cannot become a
		// successful EOF when the connection discards that payload.
		if !st.readSideClosed && (!st.finReceived || !st.sequencer.isClosed()) {
			st.readErr = st.session.err
		}
		st.closeWriteSide()
		st.closeReadSide()
	}
	st.session.maybeCloseZombieStream(st.id)
}

// Go callers may retain a handle after the connection is gone. Drop
// references while keeping any already borrowed region valid.
func (st *Stream) releaseTransportState() {
	if !st.writeSideClosed {
		st.writeSideClosed, st.writeErr = true, st.session.err
	}
	if !st.readSideClosed {
		st.readSideClosed, st.readErr = true, st.session.err
	}
	st.pendingConsumed = 0
	st.sequencer.releaseBuffer()
	st.sendBuffer = streamSendBufferInlining{}
	st.unackedFrameHeadersOffsets = nil
	st.ackListener = nil
	st.onDataAvailable = nil
	st.directWrite = false
	st.finOutstanding, st.finLost = false, false
	signalChannel(&st.readReady)
	st.notifyWriteReady()
}

func (st *Stream) resetWithError(code resetStreamError) {
	s := st.session
	if s.streamMap[st.id] != st {
		return
	}
	st.streamError = code
	s.flusher.depth++
	defer s.endPacketFlusher()
	st.maybeSendStopSending(code)
	st.maybeSendRSTStream(code, false)
	if st.readSideClosed && st.writeSideClosed && !st.isWaitingForAcks() {
		s.maybeCloseZombieStream(st.id)
	}
	s.signal()
}

func (st *Stream) resetWriteSide(code resetStreamError) {
	st.streamError = code
	st.maybeSendRSTStream(code, false)
	if st.readSideClosed && st.writeSideClosed && !st.isWaitingForAcks() {
		st.session.maybeCloseZombieStream(st.id)
	}
}

func (st *Stream) sendStopSending(code resetStreamError) {
	st.streamError = code
	st.maybeSendStopSending(code)
	if st.readSideClosed && st.writeSideClosed && !st.isWaitingForAcks() {
		st.session.maybeCloseZombieStream(st.id)
	}
}

func (st *Stream) cancelRead(code uint64) {
	st.readErr = &StreamError{ID: st.ID(), Code: code}
	st.notifyReadReset()
	st.closeReadSide()
}

func (st *Stream) isStreamFrameOutstanding(offset, dataLength uint64, fin bool) bool {
	return st.sendBuffer.isStreamDataOutstanding(offset, dataLength) || (fin && st.finOutstanding)
}

func (st *Stream) closeReadSide() {
	if st.readSideClosed {
		return
	}
	st.readSideClosed = true
	st.pendingConsumed = 0
	st.sequencer.releaseBuffer()
	signalChannel(&st.readReady)
	if st.writeSideClosed {
		// A STOP_SENDING may have left the handle's write callback pending.
		st.notifyWriteReady()
		st.session.onStreamClosed(st.id)
		st.onClose()
	}
}

func (st *Stream) closeWriteSide() {
	if st.writeSideClosed {
		return
	}
	st.writeSideClosed = true
	st.notifyWriteReady()
	if st.readSideClosed {
		st.session.onStreamClosed(st.id)
		st.onClose()
	}
}

func (st *Stream) maybeSendStopSending(code resetStreamError) {
	if st.stopSendingSent {
		return
	}
	st.session.maybeSendStopSendingFrame(st.id, code)
	st.stopSendingSent = true
	if !st.readSideClosed {
		st.cancelRead(code.ietfApplicationCode)
	}
}

func (st *Stream) maybeSendRSTStream(code resetStreamError, remote bool) {
	if st.rstSent {
		return
	}
	s := st.session
	// Bundling QPACK instructions can release the session lock and flush
	// queued writes. Stop writes before fixing RESET_STREAM's final size.
	st.rstSent = true
	if s.err == nil {
		st.writeErr = &StreamError{ID: st.ID(), Code: code.ietfApplicationCode, Remote: remote}
	}
	st.directWrite = false
	s.maybeSendRSTStreamFrame(st.id, code, st.sendBuffer.streamBytesWritten)
	st.closeWriteSide()
	s.signal()
}

func (st *Stream) onClose() {
	if !st.finSent && !st.rstSent {
		st.maybeSendRSTStream(resetErrorFromInternal(rRSTAcknowledgement), false)
		st.session.maybeCloseZombieStream(st.id)
	}
	if st.flowController.flowControlViolation() || st.session.flowController.flowControlViolation() {
		return
	}
	bytesToConsume := st.flowController.highestReceivedByteOffset - st.flowController.bytesConsumed
	st.addBytesConsumed(bytesToConsume, time.Now())
}

func (st *Stream) onWindowUpdateFrame(frame quicFrame) error {
	if st.typ == readUnidirectional {
		return newConnectionCloseFrame(qWindowUpdateReceivedOnReadUnidirectionalStream, 0, "WindowUpdateFrame received on READ_UNIDIRECTIONAL stream.", frame.typ)
	}
	if st.flowController.updateSendWindowOffset(frame.offset) {
		st.session.markConnectionLevelWriteBlocked(st.id)
	}
	return nil
}

func (st *Stream) maybeIncreaseHighestReceivedOffset(newOffset uint64) bool {
	increment := newOffset - st.flowController.highestReceivedByteOffset
	if !st.flowController.updateHighestReceivedOffset(newOffset) {
		return false
	}
	connectionFlowController := &st.session.flowController
	connectionFlowController.updateHighestReceivedOffset(connectionFlowController.highestReceivedByteOffset + increment)
	return true
}

func (st *Stream) addBytesConsumed(n uint64, now time.Time) {
	if !st.readSideClosed {
		st.flowController.addBytesConsumed(n, now)
	}
	st.session.flowController.addBytesConsumed(n, now)
}

func (st *Stream) maybeConfigSendWindowOffset(offset uint64, rejected bool) error {
	if offset < st.flowController.sendWindowOffset {
		if rejected && offset < st.flowController.bytesSent {
			return newConnectionCloseFrame(qZeroRTTUnretransmittable, 0, fmt.Sprintf("Server rejected 0-RTT, aborting because new stream max data %d for stream %d is less than currently used: %d", offset, st.id, st.flowController.bytesSent), 0)
		}
		return zeroRTTLimitReduced(rejected, fmt.Sprintf("new stream max data %d decreases current limit: %d", offset, st.flowController.sendWindowOffset))
	}
	if st.flowController.updateSendWindowOffset(offset) {
		st.session.markConnectionLevelWriteBlocked(st.id)
	}
	return nil
}

func (st *Stream) onStreamFrameAcked(offset, dataLength uint64, finAcked bool, ackDelayTime time.Duration, receiveTimestamp time.Time, newlyAckedLength *uint64, isRetransmission bool) bool {
	*newlyAckedLength = 0
	var ok bool
	*newlyAckedLength, ok = st.sendBuffer.onStreamDataAcked(offset, dataLength)
	if !ok {
		st.session.fail(newConnectionCloseFrame(qInternalError, 0, "Trying to ack unsent data.", st.session.framer.currentFrameType), false)
		return false
	}
	if !st.finSent && finAcked {
		st.session.fail(newConnectionCloseFrame(qInternalError, 0, "Trying to ack unsent fin.", st.session.framer.currentFrameType), false)
		return false
	}
	newDataAcked := *newlyAckedLength > 0 || (finAcked && st.finOutstanding)
	if finAcked {
		st.finOutstanding = false
		st.finLost = false
	}
	if !st.isWaitingForAcks() && st.writeSideClosed && !st.writeSideDataRecvdStateNotified {
		// The client has no WebTransport visitor or RESET_STREAM_AT.
		st.writeSideDataRecvdStateNotified = true
	}
	if newDataAcked && st.typ == bidirectional {
		st.onNewDataAcked(offset, dataLength, *newlyAckedLength, receiveTimestamp, ackDelayTime, isRetransmission)
	}
	if !st.isWaitingForAcks() && st.readSideClosed && st.writeSideClosed {
		st.session.maybeCloseZombieStream(st.id)
	}
	return newDataAcked
}

func (st *Stream) onStreamFrameRetransmitted(offset, dataLength uint64, finRetransmitted bool) {
	st.sendBuffer.onStreamDataRetransmitted(offset, dataLength)
	if finRetransmitted {
		st.finLost = false
	}
	if st.typ == bidirectional {
		st.onSpdyStreamFrameRetransmitted(offset, dataLength)
	}
}

func (st *Stream) onStreamFrameLost(f frameRecord) {
	if f.length > 0 {
		st.sendBuffer.onStreamDataLost(f.offset, f.length)
	}
	if f.fin && st.finOutstanding {
		st.finLost = true
	}
}

func (st *Stream) hasReceivedFinalOffset() bool {
	return st.finReceived || st.rstReceived
}

func (st *Stream) isZombie() bool {
	return st.readSideClosed && st.writeSideClosed && st.isWaitingForAcks()
}

func (st *Stream) isWaitingForAcks() bool {
	return (!st.rstSent || st.streamError.ok()) &&
		(st.sendBuffer.streamBytesOutstanding > 0 || st.finOutstanding)
}

func (st *Stream) onStreamCreatedFromPendingStream() error {
	// PendingStream already processed the type frame, including its FIN.
	// Only a later QuicStream::OnStreamFrame applies the static FIN check.
	if st.sequencer.setUnblocked() {
		return st.notifyDataAvailable()
	}
	return nil
}
