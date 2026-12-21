// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_stream.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"fmt"
	"time"
)

// Stream exposes one IETF QUIC stream. HTTP/3 receives decoder and write
// callbacks on the same network sequence as packet processing.
type Stream struct {
	sequencer       streamSequencer
	session         *Session
	priority        HttpStreamPriority
	streamBytesRead uint64
	streamError     ResetStreamError
	id              uint32
	connectionError QuicErrorCode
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
}

// A QuicStream and its sequencer share one receiver for virtual calls.
// PendingStream and CRYPTO implement only sequencedStream. A pending
// stream is rebound before it enters the session's stream map.
type streamFrameHandler interface {
	sequencedStream
	onStopSending(ResetStreamError) bool
	onStreamReset(quicFrame)
	onNewDataAcked(offset, dataLength, newlyAckedLength uint64, receiveTimestamp time.Time, ackDelayTime time.Duration, isRetransmission bool)
	onStreamFrameRetransmitted(offset, dataLength uint64, finRetransmitted bool)
	OnCanWrite()
	CloseReadSide()
	OnClose()
	destroy()
}

func (st *Stream) frameHandler() streamFrameHandler {
	return st.sequencer.stream.(streamFrameHandler)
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
// preserves the sequencer, flow controller and stream ID.
type pendingStream struct{ Stream }

func newPendingStream(id uint32, session *Session) *pendingStream {
	pending := &pendingStream{}
	pending.id = id
	pending.session = session
	pending.typ = getStreamType(id, true)
	pending.flowController = streamFlowController(id, session)
	pending.sequencer = newStreamSequencer(pending)
	pending.creationTime = time.Now()
	return pending
}

func (pending *pendingStream) onStreamFrame(frame quicFrame) {
	isStreamTooLong := frame.offset > maxStreamLength || maxStreamLength-frame.offset < uint64(frame.dataLength)
	if isStreamTooLong {
		pending.onUnrecoverableError(qStreamLengthOverflow, "Peer sends more data than allowed on this stream.")
		return
	}
	if frame.offset+uint64(frame.dataLength) > pending.sequencer.closeOffset {
		pending.onUnrecoverableError(qStreamDataBeyondCloseOffset, fmt.Sprintf("Stream %d received data with offset: %d, which is beyond close offset: %d", pending.id, frame.offset+uint64(frame.dataLength), pending.sequencer.closeOffset))
		return
	}
	if frame.fin {
		pending.finReceived = true
	}
	framePayloadSize := uint64(frame.dataLength)
	pending.streamBytesRead += framePayloadSize
	if framePayloadSize > 0 && pending.maybeIncreaseHighestReceivedOffset(frame.offset+framePayloadSize) {
		if pending.flowController.flowControlViolation() || pending.session.flowController.flowControlViolation() {
			pending.onUnrecoverableError(qFlowControlReceivedTooMuchData, "Flow control violation after increasing offset")
			return
		}
	}
	pending.sequencer.onStreamFrame(frame)
}

func (pending *pendingStream) onRSTStreamFrame(frame quicFrame) {
	if frame.offset > maxStreamLength {
		pending.onUnrecoverableError(qStreamLengthOverflow, "Reset frame stream offset overflow.")
		return
	}
	if pending.sequencer.closeOffset != ^uint64(0) && frame.offset != pending.sequencer.closeOffset {
		pending.onUnrecoverableError(qStreamMultipleOffset, fmt.Sprintf("Stream %d received new final offset: %d, which is different from close offset: %d", pending.id, frame.offset, pending.sequencer.closeOffset))
		return
	}
	pending.maybeIncreaseHighestReceivedOffset(frame.offset)
	if pending.flowController.flowControlViolation() || pending.session.flowController.flowControlViolation() {
		pending.onUnrecoverableError(qFlowControlReceivedTooMuchData, "Flow control violation after increasing offset")
		return
	}
}

// Leave the type and payload in the sequencer for ProcessPendingStream.
func (pending *pendingStream) OnDataAvailable() {}
func (pending *pendingStream) onFinRead()       {}

// A pending stream is read-unidirectional and cannot send RESET_STREAM.
func (pending *pendingStream) ResetWithError(ResetStreamError) {}

func (pending *pendingStream) addBytesConsumed(n uint64) {
	now := time.Now()
	pending.flowController.addBytesConsumed(n, now)
	pending.session.flowController.addBytesConsumed(n, now)
}

// Move the pending stream's sequencer and flow controller in place.
func newStreamFromPending(pending *pendingStream, isStatic bool) *Stream {
	st := &pending.Stream
	// ApproximateNow returns monotonic microsecond ticks. Sample each
	// endpoint at that precision before subtracting the creation time.
	start := st.session.stats.start
	elapsed := time.Since(start).Microseconds() - pending.creationTime.Sub(start).Microseconds()
	st.initializeStream(isStatic, microseconds(elapsed))
	st.sequencer.stream = st
	return st
}

func newStream(id uint32, session *Session, isStatic bool) *Stream {
	st := &Stream{
		id:             id,
		session:        session,
		flowController: streamFlowController(id, session),
	}
	st.sequencer = newStreamSequencer(st)
	st.initializeStream(isStatic, 0)
	return st
}

// Shared QuicStream constructor after the new or pending stream has
// supplied the sequencer and flow controller.
func (st *Stream) initializeStream(isStatic bool, pendingDuration time.Duration) {
	st.streamError = noResetError()
	st.creationTime = time.Now()
	st.pendingDuration = pendingDuration
	st.typ = getStreamType(st.id, st.session.isIncomingStream(st.id))
	st.isStatic = isStatic
	st.priority = HttpStreamPriority{DefaultUrgency, DefaultIncremental}
	if st.typ == writeUnidirectional {
		st.finReceived = true
		st.CloseReadSide()
	} else if st.typ == readUnidirectional {
		st.finSent = true
		st.closeWriteSide()
	}
	st.session.registerStreamPriority(st.id, isStatic, st.priority)
}

func (st *Stream) ID() uint64 { return uint64(st.id) }

func (st *Stream) StreamError() RstStreamErrorCode { return st.streamError.InternalCode() }
func (st *Stream) ConnectionError() QuicErrorCode  { return st.connectionError }

func (st *Stream) ReadingStopped() bool {
	return st.sequencer.ignoreReadData || st.readSideClosed
}

// FIN can arrive before the body at its final offset is consumed.
// Neither event closes the read side of a proxy stream on its own.
func (st *Stream) FinSent() bool         { return st.finSent }
func (st *Stream) FinReceived() bool     { return st.finReceived }
func (st *Stream) SequencerClosed() bool { return st.sequencer.isClosed() }
func (st *Stream) ReadSideClosed() bool  { return st.readSideClosed }

// WriteSideClosed observes the stream itself after a GOAWAY has
// detached its handle. Handle errors alone do not close this direction.
func (st *Stream) WriteSideClosed() bool {
	return st.writeSideClosed
}

// SetPriority updates the stream before invoking QuicSpdyStream's virtual
// hook. Sending the priority update may reenter the transport.
func (st *Stream) SetPriority(priority HttpStreamPriority) {
	st.priority = priority
	if client := st.ClientStream(); client != nil {
		client.MaybeSendPriorityUpdateFrame()
	}
	st.session.updateStreamPriority(st.id, priority)
}

func (st *Stream) destroy() {
	st.session.unregisterStreamPriority(st.id)
	st.releaseTransportState()
}

func (st *Stream) OnStreamFrame(frame quicFrame) {
	if frame.fin && st.isStatic {
		st.onUnrecoverableError(qInvalidStreamID, "Attempt to close a static stream")
		return
	}
	if st.typ == writeUnidirectional {
		st.onUnrecoverableError(qDataReceivedOnWriteUnidirectionalStream, "Data received on write unidirectional stream")
		return
	}
	isStreamTooLong := frame.offset > maxStreamLength || maxStreamLength-frame.offset < uint64(frame.dataLength)
	if isStreamTooLong {
		st.onUnrecoverableError(qStreamLengthOverflow, fmt.Sprintf("Peer sends more data than allowed on stream %d. frame: offset = %d, length = %d. %s", st.id, frame.offset, frame.dataLength, st.sequencer.debugString()))
		return
	}
	if frame.offset+uint64(frame.dataLength) > st.sequencer.closeOffset {
		st.onUnrecoverableError(qStreamDataBeyondCloseOffset, fmt.Sprintf("Stream %d received data with offset: %d, which is beyond close offset: %d", st.id, frame.offset+uint64(frame.dataLength), st.sequencer.closeOffset))
		return
	}
	if frame.fin && !st.finReceived {
		st.finReceived = true
		if st.finSent {
			st.session.streamDraining(st.id)
			st.wasDraining = true
		}
	}
	if st.readSideClosed {
		return
	}
	framePayloadSize := uint64(frame.dataLength)
	st.streamBytesRead += framePayloadSize
	if framePayloadSize > 0 && st.maybeIncreaseHighestReceivedOffset(frame.offset+framePayloadSize) {
		if st.flowController.flowControlViolation() || st.session.flowController.flowControlViolation() {
			st.onUnrecoverableError(qFlowControlReceivedTooMuchData, "Flow control violation after increasing offset")
			return
		}
	}
	st.sequencer.onStreamFrame(frame)
}

func (st *Stream) OnDataAvailable() {}

func (st *Stream) onFinRead() {
	st.finReceived = true
	st.frameHandler().CloseReadSide()
}

func (st *Stream) onStopSending(code ResetStreamError) bool {
	if st.writeSideClosed && !st.isWaitingForAcks() {
		return false
	}
	if st.isStatic {
		st.onUnrecoverableError(qInvalidStreamID, "Received STOP_SENDING for a static stream")
		return false
	}
	st.streamError = code
	st.maybeSendRSTStream(code)
	if st.readSideClosed && st.writeSideClosed && !st.isWaitingForAcks() {
		st.session.maybeCloseZombieStream(st.id)
	}
	return true
}

func (st *Stream) onStreamReset(frame quicFrame) {
	st.rstReceived = true
	if frame.offset > maxStreamLength {
		st.onUnrecoverableError(qStreamLengthOverflow, "Reset frame stream offset overflow.")
		return
	}
	if st.sequencer.closeOffset != ^uint64(0) && st.sequencer.closeOffset != frame.offset {
		st.onUnrecoverableError(qStreamMultipleOffset, fmt.Sprintf("Stream %d received new final offset: %d, which is different from close offset: %d", st.id, frame.offset, st.sequencer.closeOffset))
		return
	}
	st.maybeIncreaseHighestReceivedOffset(frame.offset)
	if st.flowController.flowControlViolation() || st.session.flowController.flowControlViolation() {
		st.onUnrecoverableError(qFlowControlReceivedTooMuchData, "Flow control violation after increasing offset")
		return
	}

	st.streamError = frame.resetStreamError()
	st.frameHandler().CloseReadSide()
}

func (st *Stream) onConnectionClosed() {
	if !st.readSideClosed || !st.writeSideClosed {
		if frame, ok := st.session.err.(*ConnectionError); ok && frame.internal != qNoError {
			st.streamError = resetErrorFromInternal(rStreamConnectionError)
			st.connectionError = frame.internal
		}
		st.closeWriteSide()
		st.frameHandler().CloseReadSide()
	}
	st.session.maybeCloseZombieStream(st.id)
}

// Reset dispatches to the same stream as the receive sequencer, including
// the QPACK cancellation in QuicSpdyStream::ResetWithError.
func (st *Stream) Reset(code RstStreamErrorCode) {
	st.sequencer.stream.ResetWithError(resetErrorFromInternal(code))
}

func (st *Stream) ResetWithError(code ResetStreamError) {
	s := st.session
	if s.streamMap[st.id] != st || st.isZombie() {
		return
	}
	st.streamError = code
	defer s.ScopedPacketFlusher()()
	st.maybeSendStopSending(code)
	st.maybeSendRSTStream(code)
	if st.readSideClosed && st.writeSideClosed && !st.isWaitingForAcks() {
		s.maybeCloseZombieStream(st.id)
	}
	s.signal()
}

func (st *Stream) resetWriteSide(code ResetStreamError) {
	st.streamError = code
	st.maybeSendRSTStream(code)
	if st.readSideClosed && st.writeSideClosed && !st.isWaitingForAcks() {
		st.session.maybeCloseZombieStream(st.id)
	}
}

func (st *Stream) sendStopSending(code ResetStreamError) {
	st.streamError = code
	st.maybeSendStopSending(code)
	if st.readSideClosed && st.writeSideClosed && !st.isWaitingForAcks() {
		st.session.maybeCloseZombieStream(st.id)
	}
}

func (st *Stream) isStreamFrameOutstanding(offset, dataLength uint64, fin bool) bool {
	return st.sendBuffer.isStreamDataOutstanding(offset, dataLength) || (fin && st.finOutstanding)
}

func (st *Stream) CloseReadSide() {
	if st.readSideClosed {
		return
	}
	st.readSideClosed = true
	st.sequencer.releaseBuffer()
	if st.writeSideClosed {
		st.session.onStreamClosed(st.id)
		st.frameHandler().OnClose()
	}
}

func (st *Stream) closeWriteSide() {
	if st.writeSideClosed {
		return
	}
	st.writeSideClosed = true
	if st.readSideClosed {
		st.session.onStreamClosed(st.id)
		st.frameHandler().OnClose()
	}
}

func (st *Stream) maybeSendStopSending(code ResetStreamError) {
	if st.stopSendingSent {
		return
	}
	st.session.maybeSendStopSendingFrame(st.id, code)
	st.stopSendingSent = true
	st.frameHandler().CloseReadSide()
}

func (st *Stream) maybeSendRSTStream(code ResetStreamError) {
	if st.rstSent {
		return
	}
	// The packet builder can reenter a writer while bundling QPACK data.
	// Freeze the final offset before handing it to the control stream.
	st.rstSent = true
	st.session.maybeSendRSTStreamFrame(st.id, code, st.sendBuffer.streamBytesWritten)
	st.closeWriteSide()
	st.session.signal()
}

func (st *Stream) onUnrecoverableError(code QuicErrorCode, details string) {
	st.session.onStreamError(code, details)
}

func (st *Stream) OnClose() {
	if !st.finSent && !st.rstSent {
		st.maybeSendRSTStream(resetErrorFromInternal(rRSTAcknowledgement))
		st.session.maybeCloseZombieStream(st.id)
	}
	if st.flowController.flowControlViolation() || st.session.flowController.flowControlViolation() {
		return
	}
	bytesToConsume := st.flowController.highestReceivedByteOffset - st.flowController.bytesConsumed
	st.addBytesConsumed(bytesToConsume)
}

func (st *Stream) onWindowUpdateFrame(frame quicFrame) {
	if st.typ == readUnidirectional {
		st.onUnrecoverableError(qWindowUpdateReceivedOnReadUnidirectionalStream, "WindowUpdateFrame received on READ_UNIDIRECTIONAL stream.")
		return
	}
	if st.flowController.updateSendWindowOffset(frame.offset) {
		st.session.markConnectionLevelWriteBlocked(st.id)
	}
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

func (st *Stream) addBytesConsumed(n uint64) {
	now := time.Now()
	if !st.readSideClosed {
		st.flowController.addBytesConsumed(n, now)
	}
	st.session.flowController.addBytesConsumed(n, now)
}

func (st *Stream) maybeConfigSendWindowOffset(newOffset uint64, wasZeroRTTRejected bool) bool {
	if newOffset < st.flowController.sendWindowOffset {
		if wasZeroRTTRejected && newOffset < st.flowController.bytesSent {
			st.onUnrecoverableError(qZeroRTTUnretransmittable, fmt.Sprintf(
				"Server rejected 0-RTT, aborting because new stream max data %d for stream %d is less than currently used: %d",
				newOffset, st.id, st.flowController.bytesSent))
			return false
		}
		errorCode := qZeroRTTResumptionLimitReduced
		errorDetails := fmt.Sprintf("new stream max data %d decreases current limit: %d", newOffset, st.flowController.sendWindowOffset)
		if wasZeroRTTRejected {
			errorCode = qZeroRTTRejectionLimitReduced
			errorDetails = "Server rejected 0-RTT, aborting because " + errorDetails
		}
		st.onUnrecoverableError(errorCode, errorDetails)
		return false
	}
	if st.flowController.updateSendWindowOffset(newOffset) {
		st.session.markConnectionLevelWriteBlocked(st.id)
	}
	return true
}

func (st *Stream) onStreamFrameAcked(offset, dataLength uint64, finAcked bool, ackDelayTime time.Duration, receiveTimestamp time.Time, newlyAckedLength *uint64, isRetransmission bool) bool {
	*newlyAckedLength = 0
	var ok bool
	*newlyAckedLength, ok = st.sendBuffer.onStreamDataAcked(offset, dataLength)
	if !ok {
		st.onUnrecoverableError(qInternalError, "Trying to ack unsent data.")
		return false
	}
	if !st.finSent && finAcked {
		st.onUnrecoverableError(qInternalError, "Trying to ack unsent fin.")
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
	// quic_notify_ack_listener_earlier is enabled.
	if newDataAcked {
		st.frameHandler().onNewDataAcked(offset, dataLength, *newlyAckedLength, receiveTimestamp, ackDelayTime, isRetransmission)
	}
	if !st.isWaitingForAcks() && st.readSideClosed && st.writeSideClosed {
		st.session.maybeCloseZombieStream(st.id)
	}
	return newDataAcked
}

func (st *Stream) onNewDataAcked(uint64, uint64, uint64, time.Time, time.Duration, bool) {}

func (st *Stream) onStreamFrameRetransmitted(offset, dataLength uint64, finRetransmitted bool) {
	st.sendBuffer.onStreamDataRetransmitted(offset, dataLength)
	if finRetransmitted {
		st.finLost = false
	}
}

func (st *Stream) onStreamFrameLost(offset, dataLength uint64, finLost bool) {
	if dataLength > 0 {
		st.sendBuffer.onStreamDataLost(offset, dataLength)
	}
	if finLost && st.finOutstanding {
		st.finLost = true
	}
}

// FinBuffered includes a FIN waiting for stream or connection flow control.
// The write side closes only after WriteBufferedData consumes that FIN.
func (st *Stream) FinBuffered() bool { return st.finBuffered }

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

func (st *Stream) onStreamCreatedFromPendingStream() {
	st.sequencer.setUnblocked()
}
