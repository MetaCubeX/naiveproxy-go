// Copyright 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/uber_received_packet_manager.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

type uberReceivedPacketManager struct {
	receivedPacketManagers             [spaceCount]receivedPacketManager
	supportsMultiplePacketNumberSpaces bool
}

func newUberReceivedPacketManager(stats *quicConnectionStats) uberReceivedPacketManager {
	var m uberReceivedPacketManager
	for i := range m.receivedPacketManagers {
		m.receivedPacketManagers[i] = newReceivedPacketManager(stats)
	}
	return m
}

func (m *uberReceivedPacketManager) isAwaitingPacket(decryptedLevel encryptionLevel, packetNumber uint64) bool {
	if !m.supportsMultiplePacketNumberSpaces {
		return m.receivedPacketManagers[0].isAwaitingPacket(packetNumber)
	}
	return m.receivedPacketManagers[getPacketNumberSpace(decryptedLevel)].isAwaitingPacket(packetNumber)
}

func (m *uberReceivedPacketManager) getUpdatedAckFrame(space packetNumberSpace, approximateNow time.Time) quicFrame {
	if !m.supportsMultiplePacketNumberSpaces {
		return m.receivedPacketManagers[0].getUpdatedAckFrame(approximateNow)
	}
	return m.receivedPacketManagers[space].getUpdatedAckFrame(approximateNow)
}

func (m *uberReceivedPacketManager) recordPacketReceived(decryptedLevel encryptionLevel, header *packetHeader, receiptTime time.Time) {
	if !m.supportsMultiplePacketNumberSpaces {
		m.receivedPacketManagers[0].recordPacketReceived(header, receiptTime)
		return
	}
	m.receivedPacketManagers[getPacketNumberSpace(decryptedLevel)].recordPacketReceived(header, receiptTime)
}

func (m *uberReceivedPacketManager) dontWaitForPacketsBefore(decryptedLevel encryptionLevel, leastUnacked uint64) {
	if !m.supportsMultiplePacketNumberSpaces {
		m.receivedPacketManagers[0].dontWaitForPacketsBefore(leastUnacked)
		return
	}
	m.receivedPacketManagers[getPacketNumberSpace(decryptedLevel)].dontWaitForPacketsBefore(leastUnacked)
}

func (m *uberReceivedPacketManager) maybeUpdateAckTimeout(shouldLastPacketInstigateAcks bool, decryptedLevel encryptionLevel,
	lastReceivedPacketNumber uint64, lastPacketReceiptTime, now time.Time, rtt *rttStats) {
	if !m.supportsMultiplePacketNumberSpaces {
		m.receivedPacketManagers[0].maybeUpdateAckTimeout(shouldLastPacketInstigateAcks, lastReceivedPacketNumber, lastPacketReceiptTime, now, rtt)
		return
	}
	m.receivedPacketManagers[getPacketNumberSpace(decryptedLevel)].maybeUpdateAckTimeout(
		shouldLastPacketInstigateAcks, lastReceivedPacketNumber, lastPacketReceiptTime, now, rtt)
}

func (m *uberReceivedPacketManager) resetAckStates(level encryptionLevel) {
	if !m.supportsMultiplePacketNumberSpaces {
		m.receivedPacketManagers[0].resetAckStates()
		return
	}
	m.receivedPacketManagers[getPacketNumberSpace(level)].resetAckStates()
	if level == initial {
		m.receivedPacketManagers[initialData].localMaxAckDelay = alarmGranularity
	}
}

func (m *uberReceivedPacketManager) enableMultiplePacketNumberSpacesSupport() {
	if m.supportsMultiplePacketNumberSpaces {
		return
	}
	if m.receivedPacketManagers[0].getLargestObserved() != noPacketNumber {
		return
	}
	// The client also applies the short delay to its first Initial ACK.
	m.receivedPacketManagers[initialData].localMaxAckDelay = alarmGranularity
	m.receivedPacketManagers[handshakeData].localMaxAckDelay = alarmGranularity
	m.supportsMultiplePacketNumberSpaces = true
}

func (m *uberReceivedPacketManager) getAckTimeout(space packetNumberSpace) time.Time {
	if !m.supportsMultiplePacketNumberSpaces {
		return m.receivedPacketManagers[0].ackTimeout
	}
	return m.receivedPacketManagers[space].ackTimeout
}

func (m *uberReceivedPacketManager) getEarliestAckTimeout() time.Time {
	var ackTimeout time.Time
	for i := range m.receivedPacketManagers {
		timeout := m.receivedPacketManagers[i].ackTimeout
		if ackTimeout.IsZero() {
			ackTimeout = timeout
			continue
		}
		if !timeout.IsZero() {
			ackTimeout = earlier(ackTimeout, timeout)
		}
	}
	return ackTimeout
}

func (m *uberReceivedPacketManager) isAckFrameEmpty(space packetNumberSpace) bool {
	if !m.supportsMultiplePacketNumberSpaces {
		return m.receivedPacketManagers[0].isAckFrameEmpty()
	}
	return m.receivedPacketManagers[space].isAckFrameEmpty()
}

func (m *uberReceivedPacketManager) setMaxAckRanges(maxAckRanges int) {
	for i := range m.receivedPacketManagers {
		m.receivedPacketManagers[i].maxAckRanges = maxAckRanges
	}
}
