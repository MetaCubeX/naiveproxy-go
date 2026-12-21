// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_sent_packet_manager.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

const (
	defaultRetransmissionTime             = 500 * time.Millisecond
	minHandshakeTimeout                   = 10 * time.Millisecond
	defaultMaxTailLossProbes              = 2
	ptoMultiplierWithoutRTTSamples        = 3
	numProbeTimeoutsForPathDegradingDelay = 4
	minTailLossProbeTimeout               = 10 * time.Millisecond
	firstPTOSRTTMultiplier                = 1.5
	ptoRTTVarMultiplier                   = 2
	maxTrackedPackets                     = 10000
)

func shouldForceRetransmission(typ transmissionType) bool {
	return typ == handshakeRetransmission || typ == ptoRetransmission
}

type retransmissionTimeoutMode int32

// EnableIetfPtoAndLossDetection disables the legacy handshake mode.
const (
	lossMode retransmissionTimeoutMode = iota + 1
	ptoMode
)

type ackResult int32

const (
	packetsNewlyAcked ackResult = iota
	noPacketsNewlyAcked
	unsentPacketsAcked
	unackablePacketsAcked
	packetsAckedInWrongPacketNumberSpace
)

type sentPacketManager struct {
	unackedPackets                                              unackedPacketMap
	stats                                                       *quicConnectionStats
	networkChangeVisitor                                        *quicConnection
	rttStats                                                    rttStats
	sendAlgorithm                                               tcpCubicSenderBytes
	lossAlgorithm                                               *uberLossAlgorithm
	pendingTimerTransmissionCount                               uint
	packetsAcked                                                []ackedPacket
	packetsLost                                                 []lostPacket
	largestNewlyAcked                                           uint64
	largestMTUAcked                                             uint16
	pacingSender                                                pacingSender
	handshakeFinished                                           bool
	sustainedBandwidthRecorder                                  sustainedBandwidthRecorder
	largestPacketPeerKnowsIsAcked                               uint64
	largestPacketsPeerKnowsIsAcked                              [spaceCount]uint64
	peerMaxAckDelay                                             time.Duration
	lastAckFrame                                                ackFrame
	rttUpdated                                                  bool
	ackedPacketsIter                                            int
	consecutivePTOCount                                         uint
	handshakePacketAcked, zeroRTTPacketAcked, oneRTTPacketAcked bool
}

func newSentPacketManager(stats *quicConnectionStats) *sentPacketManager {
	m := &sentPacketManager{
		unackedPackets:                newUnackedPacketMap(),
		stats:                         stats,
		rttStats:                      newRTTStats(),
		lossAlgorithm:                 newUberLossAlgorithm(),
		pacingSender:                  newPacingSender(),
		largestPacketPeerKnowsIsAcked: noPacketNumber,
		peerMaxAckDelay:               defaultPeerDelayedAckTime,
		lastAckFrame:                  ackFrame{largestAcked: noPacketNumber},
		ackedPacketsIter:              -1,
		largestNewlyAcked:             noPacketNumber,
	}
	for i := initialData; i < spaceCount; i++ {
		m.largestPacketsPeerKnowsIsAcked[i] = noPacketNumber
	}
	m.setSendAlgorithm(newTCPCubicSenderBytes(&m.rttStats, m.stats))
	return m
}

// The proxy sends ORIG and no independent congestion, pacing or loss
// options. RTT and ACK delay are the variable client inputs here.
func (m *sentPacketManager) setFromConfig(config *QuicConfig) {
	if config.initialRoundTripTimeUS.hasReceiveValue && config.initialRoundTripTimeUS.receiveValue > 0 {
		m.setInitialRTT(microseconds(int64(config.initialRoundTripTimeUS.receiveValue)))
	} else if config.initialRoundTripTimeUS.hasSendValue && config.initialRoundTripTimeUS.sendValue > 0 {
		m.setInitialRTT(microseconds(int64(config.initialRoundTripTimeUS.sendValue)))
	}
	if config.maxAckDelayMS.hasReceiveValue {
		m.peerMaxAckDelay = time.Duration(config.maxAckDelayMS.receiveValue) * time.Millisecond
	}
}

func (m *sentPacketManager) setHandshakeConfirmed() {
	if !m.handshakeFinished {
		m.handshakeFinished = true
		m.neuterHandshakePackets()
	}
}

func (m *sentPacketManager) postProcessNewlyAckedPackets(ackReceiveTime time.Time, rttUpdated bool, priorBytesInFlight uint64) {
	m.unackedPackets.notifyAggregatedStreamFrameAcked(m.lastAckFrame.ackDelayTime)
	m.invokeLossDetection(ackReceiveTime)
	m.maybeInvokeCongestionEvent(rttUpdated, priorBytesInFlight, ackReceiveTime)
	m.unackedPackets.removeObsoletePackets()

	m.sustainedBandwidthRecorder.recordEstimate(m.sendAlgorithm.inRecovery(), m.sendAlgorithm.inSlowStart(),
		m.sendAlgorithm.bandwidthEstimate(), ackReceiveTime, time.Now(), m.rttStats.smoothedRTT)

	if rttUpdated {
		if m.consecutivePTOCount > uint(m.stats.maxConsecutiveRTOWithForwardProgress) {
			m.stats.maxConsecutiveRTOWithForwardProgress = uint32(m.consecutivePTOCount)
		}
		m.consecutivePTOCount = 0
	}
	m.lastAckFrame.packets.removeUpTo(m.unackedPackets.leastUnacked)
}

func (m *sentPacketManager) maybeInvokeCongestionEvent(rttUpdated bool, priorInFlight uint64, eventTime time.Time) {
	if !rttUpdated && len(m.packetsAcked) == 0 && len(m.packetsLost) == 0 {
		return
	}
	m.pacingSender.onCongestionEvent(rttUpdated, priorInFlight, eventTime, m.packetsAcked, m.packetsLost)
	m.packetsAcked = m.packetsAcked[:0]
	m.packetsLost = m.packetsLost[:0]
}

func (m *sentPacketManager) markInitialPacketsForRetransmission() {
	if m.unackedPackets.packets.Empty() {
		return
	}
	packetNumber := m.unackedPackets.leastUnacked
	largestSentPacket := m.unackedPackets.largestSentPacket
	for ; packetNumber <= largestSentPacket; packetNumber++ {
		info := m.unackedPackets.getTransmissionInfo(packetNumber)
		if info.encryptionLevel == initial {
			if info.inFlight {
				m.unackedPackets.removeFromInFlight(info)
			}
			if m.unackedPackets.hasRetransmittableFrames(info) {
				m.markForRetransmission(packetNumber, allInitialRetransmission, time.Time{})
			}
		}
	}
}

func (m *sentPacketManager) markZeroRTTPacketsForRetransmission() {
	if m.unackedPackets.packets.Empty() {
		return
	}
	packetNumber := m.unackedPackets.leastUnacked
	largestSentPacket := m.unackedPackets.largestSentPacket
	for ; packetNumber <= largestSentPacket; packetNumber++ {
		info := m.unackedPackets.getTransmissionInfo(packetNumber)
		if info.encryptionLevel == earlyData {
			if info.inFlight {
				m.unackedPackets.removeFromInFlight(info)
			}
			if m.unackedPackets.hasRetransmittableFrames(info) {
				m.markForRetransmission(packetNumber, allZeroRTTRetransmission, time.Time{})
			}
		}
	}
}

func (m *sentPacketManager) neuterUnencryptedPackets() {
	m.unackedPackets.neuterUnencryptedPackets()
	m.consecutivePTOCount = 0
	m.lossAlgorithm.resetLossDetection(initialData)
}

func (m *sentPacketManager) neuterHandshakePackets() {
	m.unackedPackets.neuterHandshakePackets()
	m.consecutivePTOCount = 0
	m.lossAlgorithm.resetLossDetection(handshakeData)
}

func (m *sentPacketManager) shouldAddMaxAckDelay(space packetNumberSpace) bool {
	return space == applicationData
}

func (m *sentPacketManager) getEarliestPacketSentTimeForPTO() (packetNumberSpace, time.Time) {
	space := spaceCount
	var earliestSentTime time.Time
	for i := initialData; i < spaceCount; i++ {
		sentTime := m.unackedPackets.getLastInFlightPacketSentTime(i)
		if !m.handshakeFinished && i == applicationData {
			continue
		}
		if sentTime.IsZero() || !earliestSentTime.IsZero() && !earliestSentTime.After(sentTime) {
			continue
		}
		earliestSentTime = sentTime
		space = i
	}
	return space, earliestSentTime
}

func (m *sentPacketManager) markForRetransmission(packetNumber uint64, typ transmissionType, now time.Time) {
	info := m.unackedPackets.getTransmissionInfo(packetNumber)
	if shouldForceRetransmission(typ) {
		// A longer header or a smaller payload limit may prevent a full
		// retransmission. Leave the original packet outstanding in that case.
		if !m.unackedPackets.retransmitFrames(info, typ, now) {
			return
		}
	} else {
		m.unackedPackets.notifyFramesLost(info, typ)
		info = m.unackedPackets.getTransmissionInfo(packetNumber)
		if len(info.retransmittableFrames) != 0 {
			if typ == lossRetransmission {
				info.firstSentAfterLoss = m.unackedPackets.largestSentPacket + 1
			} else {
				info.firstSentAfterLoss = noPacketNumber
			}
		}
	}
	info = m.unackedPackets.getTransmissionInfo(packetNumber)
	info.state = retransmissionTypeToPacketState(typ)
}

func (m *sentPacketManager) recordOneSpuriousRetransmission(info *transmissionInfo) {
	m.stats.bytesSpuriouslyRetransmitted += uint64(info.bytesSent)
	m.stats.packetsSpuriouslyRetransmitted++
}

func (m *sentPacketManager) markPacketHandled(packetNumber uint64, ackReceiveTime time.Time, ackDelayTime time.Duration, receiveTimestamp time.Time, info *transmissionInfo) {
	if info.transmissionType == notRetransmission {
		m.unackedPackets.maybeAggregateAckedStreamFrame(packetNumber, ackDelayTime, receiveTimestamp, &info)
	} else {
		m.unackedPackets.notifyAggregatedStreamFrameAcked(ackDelayTime)
		info = m.unackedPackets.getTransmissionInfo(packetNumber)
		newDataAcked := m.unackedPackets.notifyFramesAcked(packetNumber, ackDelayTime, receiveTimestamp, &info)
		if !newDataAcked && info.transmissionType != notRetransmission {
			m.recordOneSpuriousRetransmission(info)
		}
	}

	if info.state == packetLost {
		space := getPacketNumberSpace(info.encryptionLevel)
		previousLargestAcked := m.unackedPackets.getLargestAckedOfPacketNumberSpace(space)
		m.lossAlgorithm.spuriousLossDetected(&m.unackedPackets, &m.rttStats, ackReceiveTime, packetNumber, previousLargestAcked)
		m.stats.packetSpuriouslyDetectedLost++
	}

	if m.networkChangeVisitor != nil && info.bytesSent > m.largestMTUAcked {
		m.largestMTUAcked = info.bytesSent
		m.networkChangeVisitor.onPathMTUIncreased(m.largestMTUAcked)
	}
	m.unackedPackets.removeFromInFlight(info)
	m.unackedPackets.removeRetransmittability(info)
	info.state = packetAcked
}

// The client uses pacing on its single path. It sends no DATAGRAM,
// ACK_FREQUENCY or ECN-marked packets.
func (m *sentPacketManager) onPacketSent(packet *serializedPacket, sentTime time.Time, hasRetransmittableData, measureRTT bool) bool {
	packetNumber := packet.packetNumber
	if m.pendingTimerTransmissionCount > 0 {
		m.pendingTimerTransmissionCount--
	}
	inFlight := hasRetransmittableData
	m.pacingSender.onPacketSent(sentTime, m.unackedPackets.bytesInFlight, packetNumber,
		uint64(len(packet.encryptedBuffer)), hasRetransmittableData)
	m.unackedPackets.addSentPacket(packet, sentTime, inFlight, measureRTT)
	return inFlight
}

func (m *sentPacketManager) onRetransmissionTimeout(now time.Time) retransmissionTimeoutMode {
	switch m.getRetransmissionMode() {
	case lossMode:
		m.stats.lossTimeoutCount++
		priorInFlight := m.unackedPackets.bytesInFlight
		m.invokeLossDetection(now)
		m.maybeInvokeCongestionEvent(false, priorInFlight, now)
		return lossMode
	case ptoMode:
		m.stats.ptoCount++
		if !m.handshakeFinished {
			m.stats.cryptoRetransmitCount++
		}
		m.consecutivePTOCount++
		m.pendingTimerTransmissionCount = 1
		return ptoMode
	}
	return m.getRetransmissionMode()
}

// Keep packet numbers across the callbacks. A retransmission can relocate
// the unacked packet deque before the next packet is processed.
func (m *sentPacketManager) maybeSendProbePacket(now time.Time) {
	if m.pendingTimerTransmissionCount == 0 {
		return
	}
	space, earliest := m.getEarliestPacketSentTimeForPTO()
	if earliest.IsZero() {
		return
	}
	var first [1]uint64
	probingPackets := first[:0]
	if !m.unackedPackets.packets.Empty() {
		packetNumber := m.unackedPackets.leastUnacked
		largestSentPacket := m.unackedPackets.largestSentPacket
		for ; packetNumber <= largestSentPacket; packetNumber++ {
			info := m.unackedPackets.getTransmissionInfo(packetNumber)
			if info.state == outstanding && m.unackedPackets.hasRetransmittableFrames(info) && getPacketNumberSpace(info.encryptionLevel) == space {
				probingPackets = append(probingPackets, packetNumber)
				if uint(len(probingPackets)) == m.pendingTimerTransmissionCount {
					break
				}
			}
		}
	}
	for _, retransmission := range probingPackets {
		m.markForRetransmission(retransmission, ptoRetransmission, now)
	}
}

func (m *sentPacketManager) retransmitDataOfSpaceIfAny(space packetNumberSpace, now time.Time) {
	if m.unackedPackets.getLastInFlightPacketSentTime(space).IsZero() {
		return
	}
	if m.unackedPackets.packets.Empty() {
		return
	}
	packetNumber := m.unackedPackets.leastUnacked
	largestSentPacket := m.unackedPackets.largestSentPacket
	for ; packetNumber <= largestSentPacket; packetNumber++ {
		info := m.unackedPackets.getTransmissionInfo(packetNumber)
		if info.state == outstanding && m.unackedPackets.hasRetransmittableFrames(info) && getPacketNumberSpace(info.encryptionLevel) == space {
			if m.pendingTimerTransmissionCount == 0 {
				m.pendingTimerTransmissionCount = 1
			}
			m.markForRetransmission(packetNumber, ptoRetransmission, now)
			return
		}
	}
}

func (m *sentPacketManager) getRetransmissionMode() retransmissionTimeoutMode {
	if !m.lossAlgorithm.getLossTimeout().IsZero() {
		return lossMode
	}
	return ptoMode
}

func (m *sentPacketManager) invokeLossDetection(now time.Time) {
	if len(m.packetsAcked) != 0 {
		m.largestNewlyAcked = m.packetsAcked[len(m.packetsAcked)-1].packetNumber
	}
	detectionStats := m.lossAlgorithm.detectLosses(&m.unackedPackets, now, &m.rttStats, m.largestNewlyAcked, m.packetsAcked, &m.packetsLost)
	if detectionStats.sentPacketsMaxSequenceReordering > m.stats.sentPacketsMaxSequenceReordering {
		m.stats.sentPacketsMaxSequenceReordering = detectionStats.sentPacketsMaxSequenceReordering
	}
	m.stats.sentPacketsNumBorderlineTimeReorderings += detectionStats.sentPacketsNumBorderlineTimeReorderings
	m.stats.totalLossDetectionResponseTime += detectionStats.totalLossDetectionResponseTime

	for _, packet := range m.packetsLost {
		info := m.unackedPackets.getTransmissionInfo(packet.packetNumber)
		m.stats.packetsLost++
		m.unackedPackets.removeFromInFlight(info)
		m.markForRetransmission(packet.packetNumber, lossRetransmission, now)
	}
}

func (m *sentPacketManager) maybeUpdateRTT(largestAcked uint64, ackDelayTime time.Duration, ackReceiveTime time.Time) bool {
	if !m.unackedPackets.isUnacked(largestAcked) {
		return false
	}
	info := m.unackedPackets.getTransmissionInfo(largestAcked)
	if info.sentTime.IsZero() {
		return false
	}
	if info.state == notContributingRTT {
		return false
	}
	sendDelta := ackReceiveTime.Sub(info.sentTime)
	minRTTAvailable := m.rttStats.minRTT != 0
	m.rttStats.updateRTT(sendDelta, ackDelayTime, ackReceiveTime)
	if !minRTTAvailable && m.rttStats.minRTT != 0 {
		m.lossAlgorithm.onMinRTTAvailable()
	}
	// The manager reports that an RTT sample was attempted even when
	// RttStats rejected the delta (for example a coarse clock reading).
	return true
}

func (m *sentPacketManager) timeUntilSend(now time.Time) time.Duration {
	if m.pendingTimerTransmissionCount > 0 {
		return 0
	}
	return m.pacingSender.timeUntilSend(now, m.unackedPackets.bytesInFlight)
}

func (m *sentPacketManager) getRetransmissionTime(now time.Time) time.Time {
	if !m.unackedPackets.hasInFlightPackets() && m.peerCompletedAddressValidation() {
		return time.Time{}
	}
	if m.pendingTimerTransmissionCount > 0 {
		return time.Time{}
	}
	switch m.getRetransmissionMode() {
	case lossMode:
		return m.lossAlgorithm.getLossTimeout()
	case ptoMode:
		space, earliestRightEdge := m.getEarliestPacketSentTimeForPTO()
		if earliestRightEdge.IsZero() {
			earliestRightEdge = now
		}
		if space == applicationData && m.consecutivePTOCount == 0 {
			firstApplicationInfo := m.unackedPackets.getFirstInFlightTransmissionInfoOfSpace(applicationData)
			if firstApplicationInfo != nil {
				return later(now, later(
					firstApplicationInfo.sentTime.Add(m.probeTimeoutDelay(space)),
					earliestRightEdge.Add(scaleDelta(m.rttStats.smoothedOrInitialRTT(), firstPTOSRTTMultiplier))))
			}
		}
		return later(now, earliestRightEdge.Add(m.probeTimeoutDelay(space)))
	}
	return time.Time{}
}

func (m *sentPacketManager) getPathDegradingDelay() time.Duration {
	return numProbeTimeoutsForPathDegradingDelay * m.ptoDelay()
}

func (m *sentPacketManager) getNetworkBlackholeDelay(numRTOsForBlackholeDetection int) time.Duration {
	return m.getNConsecutiveRetransmissionTimeoutDelay(defaultMaxTailLossProbes + numRTOsForBlackholeDetection)
}

func (m *sentPacketManager) getMTUReductionDelay(numRTOsForBlackholeDetection int) time.Duration {
	return m.getNetworkBlackholeDelay(numRTOsForBlackholeDetection / 2)
}

func (m *sentPacketManager) probeTimeoutDelay(space packetNumberSpace) time.Duration {
	if m.rttStats.smoothedRTT == 0 {
		return m.backOffPTO(max(ptoMultiplierWithoutRTTSamples*m.rttStats.initialRTT, minHandshakeTimeout))
	}
	ptoDelay := m.rttStats.smoothedRTT + max(ptoRTTVarMultiplier*m.rttStats.meanDeviation, alarmGranularity)
	if m.shouldAddMaxAckDelay(space) {
		ptoDelay += m.peerMaxAckDelay
	}
	return m.backOffPTO(ptoDelay)
}

// time.Duration is in nanoseconds, so saturate before applying the backoff.
func (m *sentPacketManager) backOffPTO(delay time.Duration) time.Duration {
	if m.consecutivePTOCount >= 63 || delay > infiniteDuration>>m.consecutivePTOCount {
		return infiniteDuration
	}
	return delay << m.consecutivePTOCount
}

// QUICHE owns the congestion controller here. The pacer borrows the
// same controller for transmission and congestion events.
func (m *sentPacketManager) setSendAlgorithm(sendAlgorithm tcpCubicSenderBytes) {
	m.sendAlgorithm = sendAlgorithm
	m.pacingSender.sender = &m.sendAlgorithm
}

func (m *sentPacketManager) estimateMaxPacketsInFlight(maxPacketLength int) uint64 {
	return m.sendAlgorithm.getCongestionWindow() / uint64(maxPacketLength)
}

func (m *sentPacketManager) onAckFrameStart(largestAcked uint64, ackDelayTime time.Duration, ackReceiveTime time.Time) {
	if m.handshakeFinished {
		if ackDelayTime > m.peerMaxAckDelay {
			ackDelayTime = m.peerMaxAckDelay
		}
	}
	m.rttUpdated = m.maybeUpdateRTT(largestAcked, ackDelayTime, ackReceiveTime)
	m.lastAckFrame.ackDelayTime = ackDelayTime
	m.ackedPacketsIter = m.lastAckFrame.packets.numIntervals() - 1
}

func (m *sentPacketManager) onAckRange(start, end uint64) {
	// The largest ACK survives trimming even if no ranges remain.
	if m.lastAckFrame.largestAcked == noPacketNumber || end > m.lastAckFrame.largestAcked+1 {
		m.unackedPackets.increaseLargestAcked(end - 1)
		m.lastAckFrame.largestAcked = end - 1
	}
	leastUnacked := m.unackedPackets.leastUnacked
	if end <= leastUnacked {
		return
	}
	// Bound work by locally tracked packets even when the peer's range
	// stretches back to the very first packet.
	start = max(start, leastUnacked)
	for {
		newlyAckedStart := start
		if m.ackedPacketsIter >= 0 {
			newlyAckedStart = max(start, m.lastAckFrame.packets[m.ackedPacketsIter].hi)
		}
		for acked := end - 1; acked >= newlyAckedStart; acked-- {
			m.packetsAcked = append(m.packetsAcked, ackedPacket{packetNumber: acked})
			if acked == firstSendingPacketNumber {
				break
			}
		}
		if m.ackedPacketsIter < 0 || start > m.lastAckFrame.packets[m.ackedPacketsIter].lo {
			return
		}
		end = min(end, m.lastAckFrame.packets[m.ackedPacketsIter].lo)
		m.ackedPacketsIter--
		if start >= end {
			break
		}
	}
}

func (m *sentPacketManager) onAckFrameEnd(ackReceiveTime time.Time, ackDecryptedLevel encryptionLevel, ecnCounts *ecnCounts) ackResult {
	priorBytesInFlight := m.unackedPackets.bytesInFlight
	ackedPacketNumberSpace := getPacketNumberSpace(ackDecryptedLevel)
	for i, j := 0, len(m.packetsAcked)-1; i < j; i, j = i+1, j-1 {
		m.packetsAcked[i], m.packetsAcked[j] = m.packetsAcked[j], m.packetsAcked[i]
	}
	for i := range m.packetsAcked {
		ackedPacket := &m.packetsAcked[i]
		info := m.unackedPackets.getTransmissionInfo(ackedPacket.packetNumber)
		if !isAckable(info.state) {
			if info.state == packetAcked {
				continue
			}
			if info.state == neverSent {
				return unsentPacketsAcked
			}
			return unackablePacketsAcked
		}
		packetNumberSpace := getPacketNumberSpace(info.encryptionLevel)
		if ackedPacketNumberSpace != packetNumberSpace {
			return packetsAckedInWrongPacketNumberSpace
		}
		m.lastAckFrame.packets.add(ackedPacket.packetNumber)
		if info.encryptionLevel == handshake {
			m.handshakePacketAcked = true
		} else if info.encryptionLevel == earlyData {
			m.zeroRTTPacketAcked = true
		} else if info.encryptionLevel == application {
			m.oneRTTPacketAcked = true
		}

		updateMaxPacketNumber(&m.largestPacketPeerKnowsIsAcked, info.largestAcked)
		updateMaxPacketNumber(&m.largestPacketsPeerKnowsIsAcked[packetNumberSpace], info.largestAcked)
		if info.inFlight {
			ackedPacket.bytesAcked = info.bytesSent
		} else {
			ackedPacket.spuriousLoss = info.state == packetLost
			m.largestNewlyAcked = ackedPacket.packetNumber
		}
		m.unackedPackets.maybeUpdateLargestAckedOfPacketNumberSpace(packetNumberSpace, ackedPacket.packetNumber)
		m.markPacketHandled(ackedPacket.packetNumber, ackReceiveTime, m.lastAckFrame.ackDelayTime, ackedPacket.receiveTimestamp, info)
	}
	// TcpCubicSenderBytes declines ECT0 and ECT1, so ECN feedback is
	// retained in the ACK frame without feeding it to the sender.
	m.lastAckFrame.ecnCounters = nil
	if ecnCounts != nil {
		counts := *ecnCounts
		m.lastAckFrame.ecnCounters = &counts
	}
	ackedNewPacket := len(m.packetsAcked) != 0
	m.postProcessNewlyAckedPackets(ackReceiveTime, m.rttUpdated, priorBytesInFlight)
	if ackedNewPacket {
		return packetsNewlyAcked
	}
	return noPacketsNewlyAcked
}

// SetInitialRtt with trusted=false, as in SetFromConfig for kIRTT.
func (m *sentPacketManager) setInitialRTT(rtt time.Duration) {
	const (
		minUntrustedInitialRTT = 10 * time.Millisecond
		maxInitialRTT          = time.Second
	)
	m.rttStats.setInitialRTT(max(minUntrustedInitialRTT, min(maxInitialRTT, rtt)))
}

func (m *sentPacketManager) getLargestAckedPacket(level encryptionLevel) uint64 {
	return m.unackedPackets.getLargestAckedOfPacketNumberSpace(getPacketNumberSpace(level))
}

func (m *sentPacketManager) leastPacketAwaitedByPeer(level encryptionLevel) uint64 {
	largestAcked := m.getLargestAckedPacket(level)
	if largestAcked == noPacketNumber {
		return firstSendingPacketNumber
	}
	leastAwaited := largestAcked + 1
	leastUnacked := m.unackedPackets.leastUnacked
	if leastUnacked != noPacketNumber && leastUnacked < leastAwaited {
		leastAwaited = leastUnacked
	}
	return leastAwaited
}

func (m *sentPacketManager) getLargestPacketPeerKnowsIsAcked(level encryptionLevel) uint64 {
	return m.largestPacketsPeerKnowsIsAcked[getPacketNumberSpace(level)]
}

func (m *sentPacketManager) bandwidthEstimate() bandwidth {
	return m.sendAlgorithm.bandwidthEstimate()
}

func (m *sentPacketManager) getNConsecutiveRetransmissionTimeoutDelay(numTimeouts int) time.Duration {
	var totalDelay time.Duration
	srtt := m.rttStats.smoothedOrInitialRTT()
	numTLPs := min(numTimeouts, defaultMaxTailLossProbes)
	numTimeouts -= numTLPs
	if numTLPs > 0 {
		minProbe := minTailLossProbeTimeout
		if !m.unackedPackets.hasMultipleInFlightPackets() {
			minProbe = scaleDelta(srtt, 1.5) + minRetransmissionTime/2
		}
		tlpDelay := max(2*srtt, minProbe)
		totalDelay += time.Duration(numTLPs) * tlpDelay
	}
	if numTimeouts == 0 {
		return totalDelay
	}

	retransmissionDelay := defaultRetransmissionTime
	if m.rttStats.smoothedRTT != 0 {
		retransmissionDelay = max(srtt+4*m.rttStats.meanDeviation, minRetransmissionTime)
	}
	totalDelay += ((1 << numTimeouts) - 1) * retransmissionDelay
	return totalDelay
}

func (m *sentPacketManager) peerCompletedAddressValidation() bool {
	return m.handshakeFinished || m.handshakePacketAcked
}

func (m *sentPacketManager) isLessThanThreePTOs(timeout time.Duration) bool {
	return timeout < 3*m.ptoDelay()
}

func (m *sentPacketManager) ptoDelay() time.Duration {
	return m.probeTimeoutDelay(applicationData)
}

func (m *sentPacketManager) onApplicationLimited() {
	// TcpCubicSenderBytes::OnApplicationLimited is empty.
	m.pacingSender.onApplicationLimited()
}
