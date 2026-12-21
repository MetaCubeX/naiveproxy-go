// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_stream.cc in NaiveProxy v154.0.8037.49-5.

package core

import "fmt"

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
	if st.session.controlFrameManager.willingToWrite() {
		st.session.signal()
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

func (st *Stream) addBytesSent(n uint64) {
	st.flowController.addBytesSent(n)
	st.session.flowController.addBytesSent(n)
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

func (st *Stream) HasBufferedData() bool {
	return st.sendBuffer.streamOffset > st.sendBuffer.streamBytesWritten
}

func (st *Stream) hasPendingRetransmission() bool {
	return st.sendBuffer.hasPendingRetransmission() || st.finLost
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

func (st *Stream) calculateSendWindowSize() uint64 {
	sendWindow := st.flowController.sendWindowSize()
	return min(sendWindow, st.session.flowController.sendWindowSize())
}
