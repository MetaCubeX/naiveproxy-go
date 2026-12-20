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
	pendingRetransmissions     quicheLinkedHashMap[uint32, bool]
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
	// Go releases the delegate when the session is torn down.
	if m.delegate == nil || m.delegate.err != nil {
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
	m.writeBufferedFrames(nil)
}

func (m *controlFrameManager) writeOrBufferRSTStream(id uint32, code resetStreamError, bytesWritten uint64) {
	m.lastControlFrameID++
	m.writeOrBufferQuicFrame(quicFrame{controlID: m.lastControlFrameID, typ: fRSTStream, id: id, resetCode: code.internal, value: code.ietfApplicationCode, offset: bytesWritten})
}

func (m *controlFrameManager) writeOrBufferWindowUpdate(id uint32, byteOffset uint64) {
	typ := fMaxStreamData
	if id == invalidStreamID {
		typ = fMaxData
	}
	m.lastControlFrameID++
	m.writeOrBufferQuicFrame(quicFrame{controlID: m.lastControlFrameID, typ: typ, id: id, offset: byteOffset})
}

func (m *controlFrameManager) writeOrBufferBlocked(id uint32, byteOffset uint64) {
	typ := fStreamDataBlocked
	if id == invalidStreamID {
		typ = fDataBlocked
	}
	m.lastControlFrameID++
	m.writeOrBufferQuicFrame(quicFrame{controlID: m.lastControlFrameID, typ: typ, id: id, offset: byteOffset})
}

func (m *controlFrameManager) writeOrBufferStreamsBlocked(streamCount uint32, unidirectional bool) {
	typ := fStreamsBlockedBidirectional
	if unidirectional {
		typ = fStreamsBlockedUnidirectional
	}
	m.lastControlFrameID++
	m.writeOrBufferQuicFrame(quicFrame{controlID: m.lastControlFrameID, typ: typ, streamCount: streamCount})
}

func (m *controlFrameManager) writeOrBufferMaxStreams(streamCount uint32, unidirectional bool) {
	typ := fMaxStreamsBidirectional
	if unidirectional {
		typ = fMaxStreamsUnidirectional
	}
	m.lastControlFrameID++
	m.writeOrBufferQuicFrame(quicFrame{controlID: m.lastControlFrameID, typ: typ, streamCount: streamCount})
	m.numBufferedMaxStreamFrames++
}

func (m *controlFrameManager) writeOrBufferStopSending(code resetStreamError, streamID uint32) {
	m.lastControlFrameID++
	m.writeOrBufferQuicFrame(quicFrame{controlID: m.lastControlFrameID, typ: fStopSending, id: streamID, resetCode: code.internal, value: code.ietfApplicationCode})
}

func (m *controlFrameManager) writeOrBufferRetireConnectionID(sequenceNumber uint64) {
	m.lastControlFrameID++
	m.writeOrBufferQuicFrame(quicFrame{controlID: m.lastControlFrameID, typ: fRetireConnectionID, value: sequenceNumber})
}

func (m *controlFrameManager) onControlFrameSent(f quicFrame) {
	id := f.controlID
	if id == 0 {
		return
	}
	if f.typ == fMaxData || f.typ == fMaxStreamData {
		stream := f.id
		if previous := m.windowUpdateFrames[stream]; previous != 0 && id > previous {
			m.onControlFrameIDAcked(previous)
		}
		m.windowUpdateFrames[stream] = id
	}
	if m.pendingRetransmissions.erase(id) {
		return
	}
	if id > m.leastUnsent {
		m.delegate.onControlFrameManagerError(qInternalError, "Try to send control frames out of order")
		return
	}
	m.leastUnsent++
}

func (m *controlFrameManager) onControlFrameAcked(f frameRecord) bool {
	if !m.onControlFrameIDAcked(f.controlID) {
		return false
	}
	if f.typ == fMaxData || f.typ == fMaxStreamData {
		stream := f.id
		if m.windowUpdateFrames[stream] == f.controlID {
			delete(m.windowUpdateFrames, stream)
		}
	}
	if (f.typ == fMaxStreamsBidirectional || f.typ == fMaxStreamsUnidirectional) && m.numBufferedMaxStreamFrames > 0 {
		m.numBufferedMaxStreamFrames--
	}
	return true
}

func (m *controlFrameManager) onControlFrameLost(id uint32) {
	if id == 0 {
		return
	}
	if id >= m.leastUnsent {
		m.delegate.onControlFrameManagerError(qInternalError, "Try to mark unsent control frame as lost")
		return
	}
	if !m.isControlFrameOutstanding(id) {
		return
	}
	if !m.pendingRetransmissions.contains(id) {
		m.pendingRetransmissions.insert(id, true)
	}
}

func (m *controlFrameManager) isControlFrameOutstanding(id uint32) bool {
	if id == 0 {
		return false
	}
	return uint64(id) < uint64(m.leastUnacked)+uint64(m.controlFrames.Size()) && id >= m.leastUnacked &&
		m.controlFrames.At(int(id-m.leastUnacked)).controlID != 0
}

func (m *controlFrameManager) hasPendingRetransmission() bool {
	return !m.pendingRetransmissions.empty()
}

func (m *controlFrameManager) willingToWrite() bool {
	return m.hasPendingRetransmission() || m.hasBufferedFrames()
}

func (m *controlFrameManager) numBufferedMaxStreams() int {
	return m.numBufferedMaxStreamFrames
}

func (m *controlFrameManager) nextPendingRetransmission() quicFrame {
	id := m.pendingRetransmissions.begin().key
	return *m.controlFrames.At(int(id - m.leastUnacked))
}

func (m *controlFrameManager) onCanWrite(p *packetBuilder) bool {
	if m.hasPendingRetransmission() {
		return m.writePendingRetransmission(p)
	}
	return m.writeBufferedFrames(p)
}

// RetransmitControlFrame does not consume the head of the loss queue or
// advance leastUnsent. This control frame was already sent.
func (m *controlFrameManager) retransmitControlFrame(flusher *scopedPacketFlusher, id uint32, typ transmissionType) bool {
	if id == 0 {
		return true
	}
	if id >= m.leastUnsent {
		m.delegate.onControlFrameManagerError(qInternalError, "Try to retransmit unsent control frame")
		return false
	}
	if !m.isControlFrameOutstanding(id) {
		return true
	}
	frame := *m.controlFrames.At(int(id - m.leastUnacked))
	p := flusher.applicationPacket(typ)
	return p != nil && m.delegate.writeControlFrame(p, copyQuicFrame(frame), typ)
}

func (m *controlFrameManager) writeBufferedFrames(p *packetBuilder) bool {
	for m.hasBufferedFrames() {
		frameToSend := *m.controlFrames.At(int(m.leastUnsent - m.leastUnacked))
		if !m.delegate.writeControlFrame(p, copyQuicFrame(frameToSend), notRetransmission) {
			return false
		}
		m.onControlFrameSent(frameToSend)
		if m.delegate.err != nil {
			return false
		}
	}
	return true
}

func (m *controlFrameManager) writePendingRetransmission(p *packetBuilder) bool {
	for m.hasPendingRetransmission() {
		pending := m.nextPendingRetransmission()
		if !m.delegate.writeControlFrame(p, copyQuicFrame(pending), lossRetransmission) {
			return false
		}
		m.onControlFrameSent(pending)
		if m.delegate.err != nil {
			return false
		}
	}
	return true
}

func (m *controlFrameManager) onControlFrameIDAcked(id uint32) bool {
	if id == 0 {
		return false
	}
	if id >= m.leastUnsent {
		m.delegate.onControlFrameManagerError(qInternalError, "Try to ack unsent control frame")
		return false
	}
	if !m.isControlFrameOutstanding(id) {
		return false
	}
	m.controlFrames.At(int(id - m.leastUnacked)).controlID = 0
	m.pendingRetransmissions.erase(id)
	for !m.controlFrames.Empty() && m.controlFrames.Front().controlID == 0 {
		m.controlFrames.PopFront()
		m.leastUnacked++
	}
	return true
}

func (m *controlFrameManager) hasBufferedFrames() bool {
	return uint64(m.leastUnsent) < uint64(m.leastUnacked)+uint64(m.controlFrames.Size())
}
