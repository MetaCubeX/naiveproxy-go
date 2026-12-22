// Copyright 2013 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_received_packet_manager.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

const (
	maxAckRanges              = 255 // QuicConnection's constructor
	maxPacketsAfterNewMissing = 4
	ackDecimationDelay        = 0.25
	ackReorderingThreshold    = 1
)

// One manager per packet number space. The connected UDP socket supplies
// no ECN metadata. The client does not negotiate ACK_FREQUENCY or IMMEDIATE_ACK.
type receivedPacketManager struct {
	peerLeastPacketAwaitingAck                        uint64
	ackFrame                                          ackFrame
	ackFrameUpdated                                   bool
	maxAckRanges                                      int
	timeLargestObserved                               time.Time
	leastReceivedPacketNumber                         uint64
	stats                                             *quicConnectionStats
	numRetransmittablePacketsReceivedSinceLastAckSent uint64
	ackFrequency                                      uint
	localMaxAckDelay                                  time.Duration
	ackTimeout                                        time.Time
	wasLastPacketMissing                              bool
	lastSentLargestAcked                              uint64
}

func newReceivedPacketManager(stats *quicConnectionStats) receivedPacketManager {
	return receivedPacketManager{
		stats:                      stats,
		peerLeastPacketAwaitingAck: noPacketNumber,
		ackFrame:                   ackFrame{largestAcked: noPacketNumber},
		leastReceivedPacketNumber:  noPacketNumber,
		ackFrequency:               defaultRetransmittablePacketsBeforeAck,
		localMaxAckDelay:           time.Duration(getDefaultDelayedAckTimeMS()) * time.Millisecond,
		lastSentLargestAcked:       noPacketNumber,
	}
}

func (m *receivedPacketManager) recordPacketReceived(header *packetHeader, receiptTime time.Time) {
	packetNumber := header.packetNumber
	m.wasLastPacketMissing = m.isMissing(packetNumber)
	m.ackFrameUpdated = true

	if largestAcked(&m.ackFrame) != noPacketNumber && largestAcked(&m.ackFrame) > packetNumber {
		m.stats.packetsReordered++
		m.stats.maxSequenceReordering = max(m.stats.maxSequenceReordering, largestAcked(&m.ackFrame)-packetNumber)
		reorderingTimeUS := receiptTime.Sub(m.timeLargestObserved).Microseconds()
		if reorderingTimeUS > m.stats.maxTimeReorderingUS {
			m.stats.maxTimeReorderingUS = reorderingTimeUS
		}
	}
	if largestAcked(&m.ackFrame) == noPacketNumber || packetNumber > largestAcked(&m.ackFrame) {
		m.ackFrame.largestAcked = packetNumber
		m.timeLargestObserved = receiptTime
	}
	m.ackFrame.packets.add(packetNumber)
	m.maybeTrimAckRanges()

	if m.leastReceivedPacketNumber != noPacketNumber {
		m.leastReceivedPacketNumber = min(m.leastReceivedPacketNumber, packetNumber)
	} else {
		m.leastReceivedPacketNumber = packetNumber
	}
}

func (m *receivedPacketManager) maybeTrimAckRanges() {
	for m.maxAckRanges > 0 && m.ackFrame.packets.numIntervals() > m.maxAckRanges {
		m.ackFrame.packets.removeSmallestInterval()
	}
}

func (m *receivedPacketManager) isMissing(packetNumber uint64) bool {
	return largestAcked(&m.ackFrame) != noPacketNumber && packetNumber < largestAcked(&m.ackFrame) &&
		!m.ackFrame.packets.contains(packetNumber)
}

func (m *receivedPacketManager) isAwaitingPacket(packetNumber uint64) bool {
	return isAwaitingPacket(&m.ackFrame, packetNumber, m.peerLeastPacketAwaitingAck)
}

func (m *receivedPacketManager) getUpdatedAckFrame(approximateNow time.Time) quicFrame {
	if m.timeLargestObserved.IsZero() {
		m.ackFrame.ackDelayTime = infiniteDuration
	} else if approximateNow.Before(m.timeLargestObserved) {
		m.ackFrame.ackDelayTime = 0
	} else {
		m.ackFrame.ackDelayTime = approximateNow.Sub(m.timeLargestObserved).Truncate(time.Microsecond)
	}
	for m.maxAckRanges > 0 && m.ackFrame.packets.numIntervals() > m.maxAckRanges {
		m.ackFrame.packets.removeSmallestInterval()
	}
	return m.ackFrame.quicFrame()
}

func (m *receivedPacketManager) dontWaitForPacketsBefore(leastUnacked uint64) {
	if leastUnacked == noPacketNumber {
		return
	}
	if m.peerLeastPacketAwaitingAck == noPacketNumber || leastUnacked > m.peerLeastPacketAwaitingAck {
		m.peerLeastPacketAwaitingAck = leastUnacked
		if packetsUpdated := m.ackFrame.packets.removeUpTo(leastUnacked); packetsUpdated {
			m.ackFrameUpdated = true
		}
	}
}

func (m *receivedPacketManager) getMaxAckDelay(lastReceivedPacketNumber uint64, rttStats *rttStats) time.Duration {
	if lastReceivedPacketNumber < m.peerFirstSendingPacketNumber()+minReceivedBeforeAckDecimation {
		return m.localMaxAckDelay
	}
	ackDelay := min(m.localMaxAckDelay, scaleDelta(rttStats.minRTT, ackDecimationDelay))
	return max(ackDelay, alarmGranularity)
}

func (m *receivedPacketManager) maybeEnableAckDecimation(lastReceivedPacketNumber uint64) {
	if lastReceivedPacketNumber < m.peerFirstSendingPacketNumber()+minReceivedBeforeAckDecimation {
		return
	}
	m.ackFrequency = maxRetransmittablePacketsBeforeAck
}

func (m *receivedPacketManager) maybeUpdateAckTimeout(shouldLastPacketInstigateAcks bool, lastReceivedPacketNumber uint64,
	lastPacketReceiptTime, now time.Time, rttStats *rttStats) {
	if !m.ackFrameUpdated {
		return
	}
	if m.wasLastPacketMissing && m.lastSentLargestAcked != noPacketNumber &&
		m.lastSentLargestAcked >= ackReorderingThreshold &&
		lastReceivedPacketNumber <= m.lastSentLargestAcked-ackReorderingThreshold {
		m.ackTimeout = now
		return
	}
	if !shouldLastPacketInstigateAcks {
		return
	}

	m.numRetransmittablePacketsReceivedSinceLastAckSent++
	m.maybeEnableAckDecimation(lastReceivedPacketNumber)
	if m.numRetransmittablePacketsReceivedSinceLastAckSent >= uint64(m.ackFrequency) {
		m.ackTimeout = now
		return
	}
	if m.hasNewMissingPackets() {
		m.ackTimeout = now
		return
	}

	if now.Before(lastPacketReceiptTime) {
		lastPacketReceiptTime = now
	}
	updatedAckTime := later(now, lastPacketReceiptTime.Add(m.getMaxAckDelay(lastReceivedPacketNumber, rttStats)))
	if m.ackTimeout.IsZero() || m.ackTimeout.After(updatedAckTime) {
		m.ackTimeout = updatedAckTime
	}
}

func (m *receivedPacketManager) resetAckStates() {
	m.ackFrameUpdated = false
	m.ackTimeout = time.Time{}
	m.numRetransmittablePacketsReceivedSinceLastAckSent = 0
	m.lastSentLargestAcked = largestAcked(&m.ackFrame)
}

func (m *receivedPacketManager) hasMissingPackets() bool {
	if m.ackFrame.packets.empty() {
		return false
	}
	if m.ackFrame.packets.numIntervals() > 1 {
		return true
	}
	return m.peerLeastPacketAwaitingAck != noPacketNumber && m.ackFrame.packets.min() > m.peerLeastPacketAwaitingAck
}

func (m *receivedPacketManager) hasNewMissingPackets() bool {
	return m.hasMissingPackets() && m.ackFrame.packets.lastIntervalLength() <= maxPacketsAfterNewMissing
}

func (m *receivedPacketManager) getLargestObserved() uint64 {
	return largestAcked(&m.ackFrame)
}

func (m *receivedPacketManager) peerFirstSendingPacketNumber() uint64 {
	if m.leastReceivedPacketNumber == noPacketNumber {
		return firstSendingPacketNumber
	}
	return m.leastReceivedPacketNumber
}

func (m *receivedPacketManager) isAckFrameEmpty() bool {
	return m.ackFrame.packets.empty()
}
