// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_stream.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"fmt"
	"net"
)

// WriteOrBufferData copies the whole fragment and its optional FIN as
// one operation. As in QuicStream, this path does not enforce the buffered
// data threshold. The HTTP layer uses it for control streams and headers.
// HTTP/3 writes bodies through WriteOrBufferBody and WaitForWriteDrain.
func (st *Stream) WriteOrBufferData(data []byte, fin bool) error {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	return st.writeOrBufferDataAtLevel(data, fin)
}

// All outbound calls use GetEncryptionLevelToSendApplicationData. The
// packet loop resolves that level in applicationPacket when it invokes
// WriteBufferedData, including writes resumed after 0-RTT rejection.
func (st *Stream) writeOrBufferDataAtLevel(data []byte, fin bool) error {
	s := st.session
	if err := st.writeError(); err != nil {
		if st.proxyWriteStopped() {
			return nil
		}
		return err
	}
	if len(data) == 0 && !fin {
		return nil
	}
	if st.finBuffered {
		return net.ErrClosed
	}
	if st.writeSideClosed {
		if st.typ == readUnidirectional {
			err := newConnectionCloseFrame(qTryToWriteDataOnReadUnidirectionalStream, 0, "Try to send data on read unidirectional stream", 0)
			s.fail(err, false)
			return err
		}
		return net.ErrClosed
	}
	if s.err != nil {
		return s.err
	}

	st.finBuffered = fin
	hadBufferedData := st.hasBufferedData()
	if len(data) > 0 {
		offset := st.sendBuffer.streamOffset
		if maxStreamLength-offset < uint64(len(data)) {
			err := newConnectionCloseFrame(qStreamLengthOverflow, 0, fmt.Sprintf("Write too many data via stream %d", st.id), fStream)
			s.fail(err, false)
			return err
		}
		st.sendBuffer.saveStreamData(data)
	}

	if (!hadBufferedData || st.directWrite) && (st.hasBufferedData() || st.finBuffered) {
		// Write the decoder instructions before returning to the outer
		// ConsumeData, ConsumeRetransmittableControlFrame or ACK alarm.
		if !hadBufferedData && st.isStatic && st.staticType == 3 {
			if p := s.packetForBundledData(); p != nil && st.writeBufferedData(p, &streamWrite{stream: st, end: st.sendBuffer.streamOffset, fin: fin}) {
				return nil
			}
		}
		s.flusher.push(st)
	}
	if fin {
		signalChannel(&st.writeReady)
	}
	return nil
}

// OnCanWrite is called for retransmission or after PopFront. The
// return value only tells the packet loop when to yield to the socket.
func (st *Stream) onCanWrite(p *packetBuilder) bool {
	if st.hasPendingRetransmission() {
		return st.writePendingRetransmission(p)
	}
	if st.writeSideClosed {
		return true
	}
	if st.hasBufferedData() || st.finBuffered && !st.finSent {
		return st.writeBufferedData(p, &st.session.flusher.active)
	}
	return true
}

func (st *Stream) maybeSendBlocked() {
	st.flowController.maybeSendBlocked()
	st.session.flowController.maybeSendBlocked()
	if !st.writeSideClosed && st.session.flowController.isBlocked() && !st.flowController.isBlocked() {
		st.directWrite = false
		st.session.markConnectionLevelWriteBlocked(st.id)
	}
	if st.session.controlFrameManager.willingToWrite() {
		st.session.signal()
	}
}

func (st *Stream) writeMemSlices(span [][]byte, fin, bufferUnconditionally bool) (consumed uint64, finConsumed bool, err error) {
	if err := st.writeError(); err != nil {
		if st.proxyWriteStopped() {
			return 0, false, nil
		}
		return 0, false, err
	}
	if len(span) == 0 && !fin {
		return 0, false, nil
	}
	if st.finBuffered {
		return 0, false, net.ErrClosed
	}
	if st.writeSideClosed {
		if st.typ == readUnidirectional {
			err := newConnectionCloseFrame(qTryToWriteDataOnReadUnidirectionalStream, 0, "Try to send data on read unidirectional stream", 0)
			st.session.fail(err, false)
			return 0, false, err
		}
		return 0, false, net.ErrClosed
	}
	if st.session.err != nil {
		return 0, false, st.session.err
	}
	hadBufferedData := st.hasBufferedData()
	if st.canWriteNewData() || len(span) == 0 || bufferUnconditionally {
		finConsumed = fin
		if len(span) != 0 {
			offset := st.sendBuffer.streamOffset
			consumed = st.sendBuffer.saveMemSliceSpan(span)
			if offset > st.sendBuffer.streamOffset || maxStreamLength < st.sendBuffer.streamOffset {
				err = newConnectionCloseFrame(qStreamLengthOverflow, 0, fmt.Sprintf("Write too many data via stream %d", st.id), 0)
				st.session.fail(err, false)
				return consumed, finConsumed, err
			}
		}
		st.finBuffered = finConsumed
		if (!hadBufferedData || st.directWrite) && (st.hasBufferedData() || st.finBuffered) {
			st.session.flusher.push(st)
		}
		if finConsumed {
			signalChannel(&st.writeReady)
		}
	}
	return consumed, finConsumed, nil
}

func (st *Stream) addBytesSent(n uint64) {
	st.flowController.addBytesSent(n)
	st.session.flowController.addBytesSent(n)
}

// RetransmitStreamData subtracts already acknowledged bytes and handles
// an outstanding FIN even when the entire payload has been acknowledged.
func (st *Stream) retransmitStreamData(flusher *scopedPacketFlusher, frame frameRecord, typ transmissionType) bool {
	var retransmission intervalSet
	retransmission.add(frame.offset, frame.offset+frame.length)
	retransmission.differenceSet(st.sendBuffer.bytesAcked)
	retransmitFin := frame.fin && st.finOutstanding
	if len(retransmission) == 0 && !retransmitFin {
		return true
	}
	p := flusher.applicationPacket(typ)
	if p == nil {
		return false
	}
	var fast bool
	for _, interval := range retransmission {
		retransmissionOffset := interval.lo
		retransmissionLength := interval.length()
		canBundleFin := retransmitFin && retransmissionOffset+retransmissionLength == st.sendBuffer.streamBytesWritten
		bytesConsumed, finConsumed := st.session.writevData(p, st, retransmissionLength, retransmissionOffset, canBundleFin, typ, &fast)
		st.onStreamFrameRetransmitted(retransmissionOffset, bytesConsumed, finConsumed)
		if canBundleFin {
			retransmitFin = !finConsumed
		}
		if bytesConsumed < retransmissionLength || (canBundleFin && !finConsumed) {
			return false
		}
	}
	if retransmitFin {
		_, finConsumed := st.session.writevData(p, st, 0, st.sendBuffer.streamBytesWritten, true, typ, &fast)
		if !finConsumed {
			return false
		}
	}
	return true
}

func (st *Stream) writeStreamData(offset, dataLength uint64, writer *dataWriter) bool {
	return st.sendBuffer.writeStreamData(offset, dataLength, writer)
}

func (st *Stream) writeBufferedData(p *packetBuilder, w *streamWrite) bool {
	s := st.session
	if s.shouldYield(st) {
		st.directWrite = false
		s.markConnectionLevelWriteBlocked(st.id)
		return true
	}
	// A queued WriteOrBufferData observes its own end, before any later writes.
	writeLength := w.end - st.sendBuffer.streamBytesWritten
	finWithZeroData := w.fin && writeLength == 0
	fin := w.fin
	sendWindow := st.calculateSendWindowSize()
	if sendWindow == 0 && !finWithZeroData {
		st.directWrite = false
		st.maybeSendBlocked()
		return true
	}
	if writeLength > sendWindow {
		fin = false
		writeLength = sendWindow
	}
	consumed, finConsumed := s.writevData(p, st, writeLength, st.sendBuffer.streamBytesWritten, fin, notRetransmission, &w.fast)
	st.sendBuffer.onStreamDataConsumed(consumed)
	st.addBytesSent(consumed)
	if st.writeSideClosed {
		return true
	}
	if consumed == writeLength {
		if !finWithZeroData {
			st.maybeSendBlocked()
		}
		if fin && finConsumed {
			st.finSent = true
			st.finOutstanding = true
			if st.finReceived {
				s.streamDraining(st)
			}
			st.closeWriteSide()
		} else if fin && !finConsumed {
			st.directWrite = false
			s.markConnectionLevelWriteBlocked(st.id)
		}
	} else {
		// QUICHE ConsumeData keeps building packets until it is blocked.
		// Resume that call after the current datagram. A pacing or writer
		// block instead moves it to the blocked list in pauseStreamWrites.
		s.flusher.continuing = true
	}
	if !st.hasBufferedData() && st.proxyHandle && st.handleErr == nil && s.err == nil {
		st.onHandleCanWrite()
	}
	if st.canWriteNewData() {
		signalChannel(&st.writeReady)
	}
	if consumed < writeLength {
		return false
	}
	if st.sendBuffer.streamBytesWritten < w.end {
		st.directWrite = false
	}
	return true
}

func (st *Stream) bufferedDataBytes() uint64 {
	return st.sendBuffer.streamOffset - st.sendBuffer.streamBytesWritten
}

func (st *Stream) canWriteNewData() bool {
	return st.bufferedDataBytes() < bufferedDataThreshold
}

func (st *Stream) canWriteNewDataAfterData(length uint64) bool {
	return st.bufferedDataBytes()+length < bufferedDataThreshold
}

func (st *Stream) hasBufferedData() bool {
	return st.sendBuffer.streamOffset > st.sendBuffer.streamBytesWritten
}

func (st *Stream) hasPendingRetransmission() bool {
	return st.sendBuffer.hasPendingRetransmission() || st.finLost
}

func (st *Stream) writePendingRetransmission(p *packetBuilder) bool {
	s := st.session
	for st.hasPendingRetransmission() {
		if !st.sendBuffer.hasPendingRetransmission() {
			_, finConsumed := s.writevData(p, st, 0, st.sendBuffer.streamBytesWritten, true, lossRetransmission, &s.flusher.lossFast)
			st.finLost = !finConsumed
			if st.finLost {
				return false
			}
		} else {
			pending := st.sendBuffer.nextPendingRetransmission()
			canBundleFin := st.finLost && pending.offset+pending.length == st.sendBuffer.streamBytesWritten
			consumed, finConsumed := s.writevData(p, st, pending.length, pending.offset, canBundleFin, lossRetransmission, &s.flusher.lossFast)
			st.onStreamFrameRetransmitted(pending.offset, consumed, finConsumed)
			if consumed < pending.length || (canBundleFin && !finConsumed) {
				s.flusher.continuing = consumed != 0
				return false
			}
		}
		if s.flusher.lossFast {
			s.flusher.lossFast = false
			return false
		}
	}
	return true
}

func (st *Stream) calculateSendWindowSize() uint64 {
	sendWindow := st.flowController.sendWindowSize()
	return minBytes(sendWindow, st.session.flowController.sendWindowSize())
}
