// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_stream.{h,cc} in NaiveProxy v154.0.8037.49-5.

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
	onStreamReset(rstStreamFrame)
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
	pending.creationTime = session.clock.approximateNow()
	return pending
}

// Leave the type and payload in the sequencer for ProcessPendingStream.
func (pending *pendingStream) OnDataAvailable() {}

func (pending *pendingStream) onFinRead() {}

func (pending *pendingStream) addBytesConsumed(n uint64) {
	pending.flowController.addBytesConsumed(n)
	pending.session.flowController.addBytesConsumed(n)
}

// A pending stream is read-unidirectional and cannot send RESET_STREAM.
func (pending *pendingStream) ResetWithError(ResetStreamError) {}

func (pending *pendingStream) onStreamFrame(frame streamFrame) {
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

func (pending *pendingStream) onRSTStreamFrame(frame rstStreamFrame) {
	if frame.byteOffset > maxStreamLength {
		pending.onUnrecoverableError(qStreamLengthOverflow, "Reset frame stream offset overflow.")
		return
	}
	if pending.sequencer.closeOffset != ^uint64(0) && frame.byteOffset != pending.sequencer.closeOffset {
		pending.onUnrecoverableError(qStreamMultipleOffset, fmt.Sprintf("Stream %d received new final offset: %d, which is different from close offset: %d", pending.id, frame.byteOffset, pending.sequencer.closeOffset))
		return
	}
	pending.maybeIncreaseHighestReceivedOffset(frame.byteOffset)
	if pending.flowController.flowControlViolation() || pending.session.flowController.flowControlViolation() {
		pending.onUnrecoverableError(qFlowControlReceivedTooMuchData, "Flow control violation after increasing offset")
		return
	}
}

// Move the pending stream's sequencer and flow controller in place.
func newStreamFromPending(pending *pendingStream, isStatic bool) *Stream {
	st := &pending.Stream
	st.initializeStream(isStatic, st.session.clock.approximateNow().Sub(pending.creationTime))
	st.sequencer.stream = st
	return st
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
	st.creationTime = st.session.clock.approximateNow()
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

func (st *Stream) ID() uint32                      { return st.id }
func (st *Stream) StreamError() RstStreamErrorCode { return st.streamError.InternalCode() }

func (st *Stream) ConnectionError() QuicErrorCode { return st.connectionError }

func (st *Stream) ReadingStopped() bool {
	return st.sequencer.ignoreReadData || st.readSideClosed
}

// WriteSideClosed observes the stream itself after a GOAWAY has
// detached its handle. Handle errors alone do not close this direction.
func (st *Stream) WriteSideClosed() bool {
	return st.writeSideClosed
}

func (st *Stream) ReadSideClosed() bool { return st.readSideClosed }

func (st *Stream) isZombie() bool {
	return st.readSideClosed && st.writeSideClosed && st.isWaitingForAcks()
}

func (st *Stream) FinReceived() bool { return st.finReceived }

// FIN can arrive before the body at its final offset is consumed.
// Neither event closes the read side of a proxy stream on its own.
func (st *Stream) FinSent() bool { return st.finSent }

func (st *Stream) hasReceivedFinalOffset() bool {
	return st.finReceived || st.rstReceived
}

// FinBuffered includes a FIN waiting for stream or connection flow control.
// The write side closes only after WriteBufferedData consumes that FIN.
func (st *Stream) FinBuffered() bool { return st.finBuffered }

func (st *Stream) destroy() {
	st.session.unregisterStreamPriority(st.id)
	st.releaseTransportState()
}

func (st *Stream) OnStreamFrame(frame streamFrame) {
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

func (st *Stream) onStreamReset(frame rstStreamFrame) {
	st.rstReceived = true
	if frame.byteOffset > maxStreamLength {
		st.onUnrecoverableError(qStreamLengthOverflow, "Reset frame stream offset overflow.")
		return
	}
	if st.sequencer.closeOffset != ^uint64(0) && st.sequencer.closeOffset != frame.byteOffset {
		st.onUnrecoverableError(qStreamMultipleOffset, fmt.Sprintf("Stream %d received new final offset: %d, which is different from close offset: %d", st.id, frame.byteOffset, st.sequencer.closeOffset))
		return
	}
	st.maybeIncreaseHighestReceivedOffset(frame.byteOffset)
	if st.flowController.flowControlViolation() || st.session.flowController.flowControlViolation() {
		st.onUnrecoverableError(qFlowControlReceivedTooMuchData, "Flow control violation after increasing offset")
		return
	}

	st.streamError = frame.error()
	st.frameHandler().CloseReadSide()
}

func (st *Stream) onConnectionClosed(frame *ConnectionError) {
	if !st.readSideClosed || !st.writeSideClosed {
		if frame != nil && frame.internal != qNoError {
			st.streamError = resetErrorFromInternal(rStreamConnectionError)
			st.connectionError = frame.internal
		}
		st.closeWriteSide()
		st.frameHandler().CloseReadSide()
	}
	st.session.maybeCloseZombieStream(st.id)
}

func (st *Stream) onFinRead() {
	st.finReceived = true
	st.frameHandler().CloseReadSide()
}

// Reset dispatches to the same stream as the receive sequencer, including
// the QPACK cancellation in QuicSpdyStream::ResetWithError.
func (st *Stream) Reset(code RstStreamErrorCode) {
	st.sequencer.stream.ResetWithError(resetErrorFromInternal(code))
}

func (st *Stream) ResetWithError(code ResetStreamError) {
	s := st.session
	// A detached Go handle can outlive the stream. A stream still
	// waiting for ACKs, however, can abandon retransmission on reset.
	if s.streamMap[st.id] != st {
		return
	}
	st.streamError = code
	defer s.ScopedPacketFlusher()()
	st.maybeSendStopSending(code)
	st.maybeSendRSTStream(code)
	if st.readSideClosed && st.writeSideClosed && !st.isWaitingForAcks() {
		s.maybeCloseZombieStream(st.id)
	}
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

func (st *Stream) onUnrecoverableError(code QuicErrorCode, details string) {
	st.session.onStreamError(code, details)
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

// WriteOrBufferData copies the whole fragment and its optional FIN as
// one operation. As in QuicStream, this path does not enforce the buffered
// data threshold. The HTTP layer uses it for control streams and headers.
// HTTP/3 writes bodies through WriteOrBufferBody.
func (st *Stream) WriteOrBufferData(data []byte, fin bool) {
	st.writeOrBufferDataAtLevel(data, fin, st.session.getEncryptionLevelToSendApplicationData())
}

func (st *Stream) writeOrBufferDataAtLevel(data []byte, fin bool, level encryptionLevel) {
	if len(data) == 0 && !fin {
		return
	}
	if st.finBuffered || st.rstSent {
		return
	}
	if st.writeSideClosed {
		if st.typ == readUnidirectional {
			st.onUnrecoverableError(qTryToWriteDataOnReadUnidirectionalStream, "Try to send data on read unidirectional stream")
		}
		return
	}
	st.finBuffered = fin
	hadBufferedData := st.HasBufferedData()
	if len(data) > 0 {
		offset := st.sendBuffer.streamOffset
		if maxStreamLength-offset < uint64(len(data)) {
			st.onUnrecoverableError(qStreamLengthOverflow, fmt.Sprintf("Write too many data via stream %d", st.id))
			return
		}
		st.sendBuffer.saveStreamData(data)
	}
	if !hadBufferedData && (st.HasBufferedData() || st.finBuffered) {
		st.writeBufferedData(level)
	}
}

func (st *Stream) OnCanWrite() {
	if st.hasPendingRetransmission() {
		st.writePendingRetransmission()
		return
	}
	if st.writeSideClosed || st.rstSent {
		return
	}
	if st.HasBufferedData() || st.finBuffered && !st.finSent {
		st.writeBufferedData(st.session.getEncryptionLevelToSendApplicationData())
	}
}

func (st *Stream) maybeSendBlocked() {
	st.flowController.maybeSendBlocked()
	st.session.flowController.maybeSendBlocked()
	if !st.writeSideClosed && st.session.flowController.isBlocked() && !st.flowController.isBlocked() {
		st.session.markConnectionLevelWriteBlocked(st.id)
	}
}

func (st *Stream) writeMemSlices(span [][]byte, fin, bufferUnconditionally bool) (consumed uint64, finConsumed bool) {
	if len(span) == 0 && !fin {
		return 0, false
	}
	if st.finBuffered || st.rstSent {
		return 0, false
	}
	if st.writeSideClosed {
		if st.typ == readUnidirectional {
			st.onUnrecoverableError(qTryToWriteDataOnReadUnidirectionalStream, "Try to send data on read unidirectional stream")
		}
		return 0, false
	}
	hadBufferedData := st.HasBufferedData()
	if st.canWriteNewData() || len(span) == 0 || bufferUnconditionally {
		finConsumed = fin
		if len(span) != 0 {
			offset := st.sendBuffer.streamOffset
			consumed = st.sendBuffer.saveMemSliceSpan(span)
			if offset > st.sendBuffer.streamOffset || maxStreamLength < st.sendBuffer.streamOffset {
				st.onUnrecoverableError(qStreamLengthOverflow, fmt.Sprintf("Write too many data via stream %d", st.id))
				return consumed, finConsumed
			}
		}
	}
	st.finBuffered = finConsumed
	if !hadBufferedData && (st.HasBufferedData() || st.finBuffered) {
		st.writeBufferedData(st.session.getEncryptionLevelToSendApplicationData())
	}
	return consumed, finConsumed
}

func (st *Stream) hasPendingRetransmission() bool {
	return st.sendBuffer.hasPendingRetransmission() || st.finLost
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
}

func (st *Stream) HasBufferedData() bool {
	return st.sendBuffer.streamOffset > st.sendBuffer.streamBytesWritten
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

func (st *Stream) onWindowUpdateFrame(frame windowUpdateFrame) {
	if st.typ == readUnidirectional {
		st.onUnrecoverableError(qWindowUpdateReceivedOnReadUnidirectionalStream, "WindowUpdateFrame received on READ_UNIDIRECTIONAL stream.")
		return
	}
	if st.flowController.updateSendWindowOffset(frame.maxData) {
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

func (st *Stream) addBytesSent(n uint64) {
	st.flowController.addBytesSent(n)
	st.session.flowController.addBytesSent(n)
}

func (st *Stream) addBytesConsumed(n uint64) {
	if !st.readSideClosed {
		st.flowController.addBytesConsumed(n)
	}
	st.session.flowController.addBytesConsumed(n)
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

// RetransmitStreamData subtracts already acknowledged bytes and handles
// an outstanding FIN even when the entire payload has been acknowledged.
func (st *Stream) retransmitStreamData(offset, dataLength uint64, fin bool, typ transmissionType) bool {
	var retransmission intervalSet
	retransmission.add(offset, offset+dataLength)
	retransmission.differenceSet(st.sendBuffer.bytesAcked)
	retransmitFin := fin && st.finOutstanding
	if len(retransmission) == 0 && !retransmitFin {
		return true
	}
	for _, interval := range retransmission {
		retransmissionOffset := interval.lo
		retransmissionLength := interval.length()
		canBundleFin := retransmitFin && retransmissionOffset+retransmissionLength == st.sendBuffer.streamBytesWritten
		bytesConsumed, finConsumed := st.session.writevData(st.id, retransmissionLength, retransmissionOffset, canBundleFin, typ, st.session.getEncryptionLevelToSendApplicationData())
		st.frameHandler().onStreamFrameRetransmitted(retransmissionOffset, bytesConsumed, finConsumed)
		if canBundleFin {
			retransmitFin = !finConsumed
		}
		if bytesConsumed < retransmissionLength || (canBundleFin && !finConsumed) {
			return false
		}
	}
	if retransmitFin {
		_, finConsumed := st.session.writevData(st.id, 0, st.sendBuffer.streamBytesWritten, true, typ, st.session.getEncryptionLevelToSendApplicationData())
		if !finConsumed {
			return false
		}
	}
	return true
}

func (st *Stream) isWaitingForAcks() bool {
	return (!st.rstSent || st.streamError.ok()) &&
		(st.sendBuffer.streamBytesOutstanding > 0 || st.finOutstanding)
}

func (st *Stream) writeStreamData(offset, dataLength uint64, writer *dataWriter) bool {
	return st.sendBuffer.writeStreamData(offset, dataLength, writer)
}

func (st *Stream) writeBufferedData(level encryptionLevel) {
	s := st.session
	if s.shouldYield(st) {
		s.markConnectionLevelWriteBlocked(st.id)
		return
	}
	writeLength := st.BufferedDataBytes()
	finWithZeroData := st.finBuffered && writeLength == 0
	fin := st.finBuffered
	sendWindow := st.calculateSendWindowSize()
	if sendWindow == 0 && !finWithZeroData {
		st.maybeSendBlocked()
		return
	}
	if writeLength > sendWindow {
		fin = false
		writeLength = sendWindow
	}
	consumed, finConsumed := s.writevData(st.id, writeLength, st.sendBuffer.streamBytesWritten, fin, notRetransmission, level)
	st.sendBuffer.onStreamDataConsumed(consumed)
	st.addBytesSent(consumed)
	if st.writeSideClosed {
		return
	}
	if consumed == writeLength {
		if !finWithZeroData {
			st.maybeSendBlocked()
		}
		if fin && finConsumed {
			st.finSent = true
			st.finOutstanding = true
			if st.finReceived {
				s.streamDraining(st.id)
				st.wasDraining = true
			}
			st.closeWriteSide()
		} else if fin && !finConsumed && !st.writeSideClosed {
			s.markConnectionLevelWriteBlocked(st.id)
		}
	} else {
		s.markConnectionLevelWriteBlocked(st.id)
	}
}

func (st *Stream) BufferedDataBytes() uint64 {
	return st.sendBuffer.streamOffset - st.sendBuffer.streamBytesWritten
}

func (st *Stream) canWriteNewData() bool {
	return st.BufferedDataBytes() < bufferedDataThreshold
}

func (st *Stream) canWriteNewDataAfterData(length uint64) bool {
	return st.BufferedDataBytes()+length < bufferedDataThreshold
}

func (st *Stream) writePendingRetransmission() {
	s := st.session
	for st.hasPendingRetransmission() {
		if !st.sendBuffer.hasPendingRetransmission() {
			_, finConsumed := s.writevData(st.id, 0, st.sendBuffer.streamBytesWritten, true, lossRetransmission, s.getEncryptionLevelToSendApplicationData())
			st.finLost = !finConsumed
			if st.finLost {
				return
			}
		} else {
			pending := st.sendBuffer.nextPendingRetransmission()
			canBundleFin := st.finLost && pending.offset+pending.length == st.sendBuffer.streamBytesWritten
			consumed, finConsumed := s.writevData(st.id, pending.length, pending.offset, canBundleFin, lossRetransmission, s.getEncryptionLevelToSendApplicationData())
			st.frameHandler().onStreamFrameRetransmitted(pending.offset, consumed, finConsumed)
			if consumed < pending.length || canBundleFin && !finConsumed {
				return
			}
		}
	}
}

func (st *Stream) onStreamCreatedFromPendingStream() {
	st.sequencer.setUnblocked()
}

func (st *Stream) calculateSendWindowSize() uint64 {
	sendWindow := st.flowController.sendWindowSize()
	return min(sendWindow, st.session.flowController.sendWindowSize())
}
