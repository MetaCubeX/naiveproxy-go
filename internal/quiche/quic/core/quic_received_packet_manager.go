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
	peerLeastAwaiting                                 uint64
	frame                                             ackFrame
	updated                                           bool
	maxAckRanges                                      int
	timeLargestObserved                               time.Time
	leastReceived                                     uint64
	stats                                             *quicConnectionStats
	numRetransmittablePacketsReceivedSinceLastAckSent uint64
	frequency                                         uint
	localMaxAckDelay                                  time.Duration
	ackTimeout                                        time.Time
	wasLastPacketMissing                              bool
	lastSentLargestAcked                              uint64
}

func newReceivedPacketManager(stats *quicConnectionStats) receivedPacketManager {
	return receivedPacketManager{
		stats:                stats,
		peerLeastAwaiting:    noPacketNumber,
		frame:                ackFrame{largestAcked: noPacketNumber},
		leastReceived:        noPacketNumber,
		frequency:            defaultRetransmittablePacketsBeforeAck,
		localMaxAckDelay:     defaultDelayedAckTime,
		lastSentLargestAcked: noPacketNumber,
	}
}

func (m *receivedPacketManager) recordPacketReceived(header *packetHeader, receiptTime time.Time) {
	packetNumber := header.packetNumber
	m.wasLastPacketMissing = m.isMissing(packetNumber)
	m.updated = true

	if largestAcked(&m.frame) != noPacketNumber && largestAcked(&m.frame) > packetNumber {
		m.stats.packetsReordered++
		m.stats.maxSequenceReordering = maxBytes(m.stats.maxSequenceReordering, largestAcked(&m.frame)-packetNumber)
		reorderingTimeUS := receiptTime.Sub(m.timeLargestObserved).Microseconds()
		if reorderingTimeUS > m.stats.maxTimeReorderingUS {
			m.stats.maxTimeReorderingUS = reorderingTimeUS
		}
	}
	if largestAcked(&m.frame) == noPacketNumber || packetNumber > largestAcked(&m.frame) {
		m.frame.largestAcked = packetNumber
		m.timeLargestObserved = receiptTime
	}
	m.frame.packets.add(packetNumber)
	m.maybeTrimAckRanges()

	if m.leastReceived != noPacketNumber {
		m.leastReceived = minBytes(m.leastReceived, packetNumber)
	} else {
		m.leastReceived = packetNumber
	}
}

func (m *receivedPacketManager) maybeTrimAckRanges() {
	for m.maxAckRanges > 0 && m.frame.packets.numIntervals() > m.maxAckRanges {
		m.frame.packets.removeSmallestInterval()
	}
}

func (m *receivedPacketManager) isMissing(packetNumber uint64) bool {
	return largestAcked(&m.frame) != noPacketNumber && packetNumber < largestAcked(&m.frame) &&
		!m.frame.packets.contains(packetNumber)
}

func (m *receivedPacketManager) isAwaitingPacket(packetNumber uint64) bool {
	return isAwaitingPacket(&m.frame, packetNumber, m.peerLeastAwaiting)
}

func (m *receivedPacketManager) getUpdatedAckFrame(approximateNow time.Time) quicFrame {
	if m.timeLargestObserved.IsZero() {
		m.frame.ackDelayTime = infiniteDuration
	} else if approximateNow.Before(m.timeLargestObserved) {
		m.frame.ackDelayTime = 0
	} else {
		m.frame.ackDelayTime = approximateNow.Sub(m.timeLargestObserved).Truncate(time.Microsecond)
	}
	for m.maxAckRanges > 0 && m.frame.packets.numIntervals() > m.maxAckRanges {
		m.frame.packets.removeSmallestInterval()
	}
	return quicFrame{typ: fAck, ack: &m.frame}
}

func (m *receivedPacketManager) dontWaitForPacketsBefore(leastUnacked uint64) {
	if leastUnacked == noPacketNumber {
		return
	}
	if m.peerLeastAwaiting == noPacketNumber || leastUnacked > m.peerLeastAwaiting {
		m.peerLeastAwaiting = leastUnacked
		if packetsUpdated := m.frame.packets.removeUpTo(leastUnacked); packetsUpdated {
			m.updated = true
		}
	}
}

func (m *receivedPacketManager) getMaxAckDelay(lastReceivedPacketNumber uint64, rttStats *rttStats) time.Duration {
	if lastReceivedPacketNumber < m.peerFirstSendingPacketNumber()+minReceivedBeforeAckDecimation {
		return m.localMaxAckDelay
	}
	ackDelay := minDelta(m.localMaxAckDelay, scaleDelta(rttStats.minimum, ackDecimationDelay))
	return maxDelta(ackDelay, alarmGranularity)
}

func (m *receivedPacketManager) maybeEnableAckDecimation(lastReceivedPacketNumber uint64) {
	if lastReceivedPacketNumber < m.peerFirstSendingPacketNumber()+minReceivedBeforeAckDecimation {
		return
	}
	m.frequency = maxRetransmittablePacketsBeforeAck
}

func (m *receivedPacketManager) maybeUpdateAckTimeout(shouldLastPacketInstigateAcks bool, lastReceivedPacketNumber uint64,
	lastPacketReceiptTime, now time.Time, rttStats *rttStats) {
	if !m.updated {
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
	if m.numRetransmittablePacketsReceivedSinceLastAckSent >= uint64(m.frequency) {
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
	m.updated = false
	m.ackTimeout = time.Time{}
	m.numRetransmittablePacketsReceivedSinceLastAckSent = 0
	m.lastSentLargestAcked = largestAcked(&m.frame)
}

func (m *receivedPacketManager) hasMissingPackets() bool {
	if m.frame.packets.empty() {
		return false
	}
	if m.frame.packets.numIntervals() > 1 {
		return true
	}
	return m.peerLeastAwaiting != noPacketNumber && m.frame.packets.min() > m.peerLeastAwaiting
}

func (m *receivedPacketManager) hasNewMissingPackets() bool {
	return m.hasMissingPackets() && m.frame.packets.lastIntervalLength() <= maxPacketsAfterNewMissing
}

func (m *receivedPacketManager) getLargestObserved() uint64 {
	return largestAcked(&m.frame)
}

func (m *receivedPacketManager) peerFirstSendingPacketNumber() uint64 {
	if m.leastReceived == noPacketNumber {
		return firstSendingPacketNumber
	}
	return m.leastReceived
}

func (m *receivedPacketManager) isAckFrameEmpty() bool {
	return m.frame.packets.empty()
}
