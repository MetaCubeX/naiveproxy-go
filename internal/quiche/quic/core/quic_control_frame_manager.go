// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_control_frame_manager.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"fmt"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

const maxNumControlFrames = 1000

type controlFrameManager struct {
	controlFrames              common.QuicheCircularDeque[quicFrame]
	lastControlFrameID         uint32
	leastUnacked, leastUnsent  uint32
	pendingRetransmissions     common.QuicheLinkedHashMap[uint32, bool]
	delegate                   *Session
	windowUpdateFrames         map[uint32]uint32
	numBufferedMaxStreamFrames int
}

func newControlFrameManager(session *Session) controlFrameManager {
	return controlFrameManager{
		leastUnacked:       1,
		leastUnsent:        1,
		delegate:           session,
		windowUpdateFrames: make(map[uint32]uint32),
	}
}

func (m *controlFrameManager) writeOrBufferQuicFrame(f quicFrame) {
	// Destroying the session detaches this Go delegate.
	if m.delegate == nil {
		return
	}
	hadBufferedFrames := m.hasBufferedFrames()
	m.controlFrames.EmplaceBack(f)
	if m.controlFrames.Size() > maxNumControlFrames {
		m.delegate.onControlFrameManagerError(qTooManyBufferedControlFrames, fmt.Sprintf("More than %dbuffered control frames, least_unacked: %d, least_unsent_: %d", maxNumControlFrames, m.leastUnacked, m.leastUnsent))
		return
	}
	if hadBufferedFrames {
		return
	}
	m.writeBufferedFrames()
}

func (m *controlFrameManager) writeOrBufferRSTStream(id uint32, code ResetStreamError, bytesWritten uint64) {
	m.lastControlFrameID++
	m.writeOrBufferQuicFrame(rstStreamFrame{
		controlFrameID: m.lastControlFrameID,
		streamID:       id,
		errorCode:      code.internal,
		ietfErrorCode:  code.ietfApplicationCode,
		byteOffset:     bytesWritten,
	}.quicFrame())
}

func (m *controlFrameManager) writeOrBufferWindowUpdate(id uint32, byteOffset uint64) {
	m.lastControlFrameID++
	m.writeOrBufferQuicFrame(windowUpdateFrame{
		controlFrameID: m.lastControlFrameID,
		streamID:       id,
		maxData:        byteOffset,
	}.quicFrame())
}

func (m *controlFrameManager) writeOrBufferBlocked(id uint32, byteOffset uint64) {
	m.lastControlFrameID++
	m.writeOrBufferQuicFrame(blockedFrame{
		controlFrameID: m.lastControlFrameID,
		streamID:       id,
		offset:         byteOffset,
	}.quicFrame())
}

func (m *controlFrameManager) writeOrBufferStreamsBlocked(streamCount uint32, unidirectional bool) {
	m.lastControlFrameID++
	m.writeOrBufferQuicFrame(streamsBlockedFrame{
		controlFrameID: m.lastControlFrameID,
		streamCount:    streamCount,
		unidirectional: unidirectional,
	}.quicFrame())
}

func (m *controlFrameManager) writeOrBufferMaxStreams(streamCount uint32, unidirectional bool) {
	m.lastControlFrameID++
	m.writeOrBufferQuicFrame(maxStreamsFrame{
		controlFrameID: m.lastControlFrameID,
		streamCount:    streamCount,
		unidirectional: unidirectional,
	}.quicFrame())
	m.numBufferedMaxStreamFrames++
}

func (m *controlFrameManager) writeOrBufferStopSending(code ResetStreamError, streamID uint32) {
	m.lastControlFrameID++
	m.writeOrBufferQuicFrame(stopSendingFrame{
		controlFrameID: m.lastControlFrameID,
		streamID:       streamID,
		errorCode:      code.internal,
		ietfErrorCode:  code.ietfApplicationCode,
	}.quicFrame())
}

func (m *controlFrameManager) writeOrBufferRetireConnectionID(sequenceNumber uint64) {
	m.lastControlFrameID++
	m.writeOrBufferQuicFrame(retireConnectionIDFrame{
		controlFrameID: m.lastControlFrameID,
		sequenceNumber: sequenceNumber,
	}.quicFrame())
}

func (m *controlFrameManager) onControlFrameSent(f quicFrame) {
	id := getControlFrameID(&f)
	if id == 0 {
		return
	}
	if f.typ == frameWindowUpdate {
		stream := f.windowUpdateFrame.streamID
		if previous := m.windowUpdateFrames[stream]; previous != 0 && id > previous {
			m.onControlFrameIDAcked(previous)
		}
		m.windowUpdateFrames[stream] = id
	}
	if m.pendingRetransmissions.Erase(id) {
		return
	}
	if id > m.leastUnsent {
		m.delegate.onControlFrameManagerError(qInternalError, "Try to send control frames out of order")
		return
	}
	m.leastUnsent++
}

func (m *controlFrameManager) onControlFrameAcked(frame quicFrame) bool {
	id := getControlFrameID(&frame)
	if !m.onControlFrameIDAcked(id) {
		return false
	}
	if frame.typ == frameWindowUpdate {
		stream := frame.windowUpdateFrame.streamID
		if m.windowUpdateFrames[stream] == id {
			delete(m.windowUpdateFrames, stream)
		}
	}
	if frame.typ == frameMaxStreams && m.numBufferedMaxStreamFrames > 0 {
		m.numBufferedMaxStreamFrames--
	}
	return true
}

func (m *controlFrameManager) onControlFrameLost(frame quicFrame) {
	id := getControlFrameID(&frame)
	if id == 0 {
		return
	}
	if id >= m.leastUnsent {
		m.delegate.onControlFrameManagerError(qInternalError, "Try to mark unsent control frame as lost")
		return
	}
	if id < m.leastUnacked || getControlFrameID(m.controlFrames.At(int(id-m.leastUnacked))) == 0 {
		return
	}
	if !m.pendingRetransmissions.Contains(id) {
		m.pendingRetransmissions.Insert(id, true)
	}
}

func (m *controlFrameManager) isControlFrameOutstanding(frame quicFrame) bool {
	id := getControlFrameID(&frame)
	if id == 0 {
		return false
	}
	return uint64(id) < uint64(m.leastUnacked)+uint64(m.controlFrames.Size()) && id >= m.leastUnacked &&
		getControlFrameID(m.controlFrames.At(int(id-m.leastUnacked))) != 0
}

func (m *controlFrameManager) hasPendingRetransmission() bool {
	return !m.pendingRetransmissions.Empty()
}

func (m *controlFrameManager) willingToWrite() bool {
	return m.hasPendingRetransmission() || m.hasBufferedFrames()
}

func (m *controlFrameManager) numBufferedMaxStreams() int {
	return m.numBufferedMaxStreamFrames
}

func (m *controlFrameManager) nextPendingRetransmission() quicFrame {
	id := m.pendingRetransmissions.Begin().Key()
	return *m.controlFrames.At(int(id - m.leastUnacked))
}

func (m *controlFrameManager) onCanWrite() {
	if m.hasPendingRetransmission() {
		m.writePendingRetransmission()
		return
	}
	m.writeBufferedFrames()
}

// RetransmitControlFrame does not consume the head of the loss queue or
// advance leastUnsent. This control frame was already sent.
func (m *controlFrameManager) retransmitControlFrame(frame quicFrame, typ transmissionType) bool {
	id := getControlFrameID(&frame)
	if id == 0 {
		return true
	}
	if id >= m.leastUnsent {
		m.delegate.onControlFrameManagerError(qInternalError, "Try to retransmit unsent control frame")
		return false
	}
	if id < m.leastUnacked || getControlFrameID(m.controlFrames.At(int(id-m.leastUnacked))) == 0 {
		return true
	}
	frameCopy := copyRetransmittableControlFrame(frame)
	return m.delegate.writeControlFrame(frameCopy, typ)
}

func (m *controlFrameManager) writeBufferedFrames() {
	for m.hasBufferedFrames() {
		frameToSend := *m.controlFrames.At(int(m.leastUnsent - m.leastUnacked))
		frameCopy := copyRetransmittableControlFrame(frameToSend)
		if !m.delegate.writeControlFrame(frameCopy, notRetransmission) {
			break
		}
		m.onControlFrameSent(frameToSend)
	}
}

func (m *controlFrameManager) writePendingRetransmission() {
	for m.hasPendingRetransmission() {
		pending := m.nextPendingRetransmission()
		frameCopy := copyRetransmittableControlFrame(pending)
		if !m.delegate.writeControlFrame(frameCopy, lossRetransmission) {
			break
		}
		m.onControlFrameSent(pending)
	}
}

func (m *controlFrameManager) onControlFrameIDAcked(id uint32) bool {
	if id == 0 {
		return false
	}
	if id >= m.leastUnsent {
		m.delegate.onControlFrameManagerError(qInternalError, "Try to ack unsent control frame")
		return false
	}
	if id < m.leastUnacked || getControlFrameID(m.controlFrames.At(int(id-m.leastUnacked))) == 0 {
		return false
	}
	setControlFrameID(0, m.controlFrames.At(int(id-m.leastUnacked)))
	m.pendingRetransmissions.Erase(id)
	for !m.controlFrames.Empty() && getControlFrameID(m.controlFrames.Front()) == 0 {
		m.controlFrames.PopFront()
		m.leastUnacked++
	}
	return true
}

func (m *controlFrameManager) hasBufferedFrames() bool {
	return uint64(m.leastUnsent) < uint64(m.leastUnacked)+uint64(m.controlFrames.Size())
}
