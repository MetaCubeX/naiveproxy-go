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
	unacked                                   unackedPacketMap
	stats                                     *quicConnectionStats
	networkChangeVisitor                      *quicConnection
	rtt                                       rttStats
	loss                                      *uberLossAlgorithm
	pendingTimerTransmissionCount             uint
	acked                                     []ackedPacket
	lost                                      []lostPacket
	largestNewlyAcked                         uint64
	largestMTUAcked                           uint16
	pacing                                    pacingSender
	handshakeFinished                         bool
	sustainedBandwidthRecorder                sustainedBandwidthRecorder
	largestPacketPeerKnowsIsAcked             uint64
	largestPacketsPeerKnowsIsAcked            [spaceCount]uint64
	peerMaxAckDelay                           time.Duration
	lastAckFrame                              ackFrame
	rttUpdated                                bool
	ackedPacketsIter                          int
	consecutivePTO                            uint
	handshakeAcked, zeroRTTAcked, oneRTTAcked bool
}

func newSentPacketManager(stats *quicConnectionStats) *sentPacketManager {
	m := &sentPacketManager{
		stats:                         stats,
		unacked:                       newUnackedPacketMap(),
		largestPacketPeerKnowsIsAcked: noPacketNumber,
		rtt:                           newRTTStats(),
		loss:                          newUberLossAlgorithm(),
		peerMaxAckDelay:               defaultPeerDelayedAckTime,
		lastAckFrame:                  ackFrame{largestAcked: noPacketNumber},
		ackedPacketsIter:              -1,
		largestNewlyAcked:             noPacketNumber,
	}
	m.pacing = newPacingSender(&m.rtt, m.stats)
	for i := initialData; i < spaceCount; i++ {
		m.largestPacketsPeerKnowsIsAcked[i] = noPacketNumber
	}
	return m
}

// The proxy sends ORIG and no independent congestion, pacing or loss
// options. RTT and ACK delay are the variable client inputs here.
func (m *sentPacketManager) setFromConfig(config *quicConfig) {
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
	m.unacked.notifyAggregatedStreamFrameAcked(m.lastAckFrame.ackDelayTime)
	m.invokeLossDetection(ackReceiveTime)
	m.maybeInvokeCongestionEvent(rttUpdated, priorBytesInFlight, ackReceiveTime)
	m.unacked.removeObsoletePackets()

	sender := &m.pacing.sender
	m.sustainedBandwidthRecorder.recordEstimate(sender.inRecovery(), sender.inSlowStart(), sender.bandwidthEstimate(), ackReceiveTime, time.Now(), m.rtt.smoothed)

	if rttUpdated {
		if m.consecutivePTO > uint(m.stats.maxConsecutiveRTOWithForwardProgress) {
			m.stats.maxConsecutiveRTOWithForwardProgress = uint32(m.consecutivePTO)
		}
		m.consecutivePTO = 0
	}
	m.lastAckFrame.packets.removeUpTo(m.unacked.least)
}

func (m *sentPacketManager) maybeInvokeCongestionEvent(rttUpdated bool, priorInFlight uint64, eventTime time.Time) {
	if !rttUpdated && len(m.acked) == 0 && len(m.lost) == 0 {
		return
	}
	m.pacing.onCongestionEvent(rttUpdated, priorInFlight, eventTime, m.acked, m.lost)
	m.acked = m.acked[:0]
	m.lost = m.lost[:0]
}

func (m *sentPacketManager) markInitialPacketsForRetransmission() {
	if m.unacked.packets.Empty() {
		return
	}
	packetNumber := m.unacked.least
	largestSentPacket := m.unacked.largestSent
	for ; packetNumber <= largestSentPacket; packetNumber++ {
		info := m.unacked.getTransmissionInfo(packetNumber)
		if info.level == initial {
			if info.inFlight {
				m.unacked.removeFromInFlight(info)
			}
			if m.unacked.hasRetransmittableFrames(info) {
				m.markForRetransmission(packetNumber, allInitialRetransmission, time.Time{})
			}
		}
	}
}

func (m *sentPacketManager) markZeroRTTPacketsForRetransmission() {
	if m.unacked.packets.Empty() {
		return
	}
	packetNumber := m.unacked.least
	largestSentPacket := m.unacked.largestSent
	for ; packetNumber <= largestSentPacket; packetNumber++ {
		info := m.unacked.getTransmissionInfo(packetNumber)
		if info.level == earlyData {
			if info.inFlight {
				m.unacked.removeFromInFlight(info)
			}
			if m.unacked.hasRetransmittableFrames(info) {
				m.markForRetransmission(packetNumber, allZeroRTTRetransmission, time.Time{})
			}
		}
	}
}

func (m *sentPacketManager) neuterUnencryptedPackets() {
	m.unacked.neuterUnencryptedPackets()
	m.consecutivePTO = 0
	m.loss.resetLossDetection(initialData)
}

func (m *sentPacketManager) neuterHandshakePackets() {
	m.unacked.neuterHandshakePackets()
	m.consecutivePTO = 0
	m.loss.resetLossDetection(handshakeData)
}

func (m *sentPacketManager) shouldAddMaxAckDelay(space packetNumberSpace) bool {
	return space == applicationData
}

func (m *sentPacketManager) getEarliestPacketSentTimeForPTO() (packetNumberSpace, time.Time) {
	space := spaceCount
	var earliestSentTime time.Time
	for i := initialData; i < spaceCount; i++ {
		sentTime := m.unacked.getLastInFlightPacketSentTime(i)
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
	info := m.unacked.getTransmissionInfo(packetNumber)
	if shouldForceRetransmission(typ) {
		// A longer header or a smaller payload limit may prevent a full
		// retransmission. Leave the original packet outstanding in that case.
		if !m.unacked.retransmitFrames(info, typ, now) {
			return
		}
	} else {
		m.unacked.notifyFramesLost(info, typ)
		info = m.unacked.getTransmissionInfo(packetNumber)
		if len(info.frames) != 0 {
			if typ == lossRetransmission {
				info.firstSentAfterLoss = m.unacked.largestSent + 1
			} else {
				info.firstSentAfterLoss = noPacketNumber
			}
		}
	}
	info = m.unacked.getTransmissionInfo(packetNumber)
	info.state = retransmissionTypeToPacketState(typ)
}

func (m *sentPacketManager) recordOneSpuriousRetransmission(info *transmissionInfo) {
	m.stats.bytesSpuriouslyRetransmitted += uint64(info.bytes)
	m.stats.packetsSpuriouslyRetransmitted++
}

func (m *sentPacketManager) markPacketHandled(packetNumber uint64, ackReceiveTime time.Time, ackDelayTime time.Duration, receiveTimestamp time.Time, info *transmissionInfo) {
	if info.transmissionType == notRetransmission {
		m.unacked.maybeAggregateAckedStreamFrame(packetNumber, ackDelayTime, receiveTimestamp, &info)
	} else {
		m.unacked.notifyAggregatedStreamFrameAcked(ackDelayTime)
		info = m.unacked.getTransmissionInfo(packetNumber)
		newDataAcked := m.unacked.notifyFramesAcked(packetNumber, ackDelayTime, receiveTimestamp, &info)
		if !newDataAcked && info.transmissionType != notRetransmission {
			m.recordOneSpuriousRetransmission(info)
		}
	}

	if info.state == packetLost {
		space := getPacketNumberSpace(info.level)
		previousLargestAcked := m.unacked.getLargestAckedOfPacketNumberSpace(space)
		m.loss.spuriousLossDetected(&m.unacked, &m.rtt, ackReceiveTime, packetNumber, previousLargestAcked)
		m.stats.packetSpuriouslyDetectedLost++
	}

	if m.networkChangeVisitor != nil && info.bytes > m.largestMTUAcked {
		m.largestMTUAcked = info.bytes
		m.networkChangeVisitor.onPathMTUIncreased(m.largestMTUAcked)
	}
	m.unacked.removeFromInFlight(info)
	m.unacked.removeRetransmittability(info)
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
	m.pacing.onPacketSent(sentTime, m.unacked.bytesInFlight, packetNumber, uint64(len(packet.encryptedBuffer)), hasRetransmittableData)
	m.unacked.addSentPacket(packet, sentTime, inFlight, measureRTT)
	return inFlight
}

func (m *sentPacketManager) onRetransmissionTimeout(now time.Time) retransmissionTimeoutMode {
	switch m.getRetransmissionMode() {
	case lossMode:
		m.stats.lossTimeoutCount++
		priorInFlight := m.unacked.bytesInFlight
		m.invokeLossDetection(now)
		m.maybeInvokeCongestionEvent(false, priorInFlight, now)
		return lossMode
	case ptoMode:
		m.stats.ptoCount++
		if !m.handshakeFinished {
			m.stats.cryptoRetransmitCount++
		}
		m.consecutivePTO++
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
	if !m.unacked.packets.Empty() {
		packetNumber := m.unacked.least
		largestSentPacket := m.unacked.largestSent
		for ; packetNumber <= largestSentPacket; packetNumber++ {
			info := m.unacked.getTransmissionInfo(packetNumber)
			if info.state == outstanding && m.unacked.hasRetransmittableFrames(info) && getPacketNumberSpace(info.level) == space {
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
	if m.unacked.getLastInFlightPacketSentTime(space).IsZero() {
		return
	}
	if m.unacked.packets.Empty() {
		return
	}
	packetNumber := m.unacked.least
	largestSentPacket := m.unacked.largestSent
	for ; packetNumber <= largestSentPacket; packetNumber++ {
		info := m.unacked.getTransmissionInfo(packetNumber)
		if info.state == outstanding && m.unacked.hasRetransmittableFrames(info) && getPacketNumberSpace(info.level) == space {
			if m.pendingTimerTransmissionCount == 0 {
				m.pendingTimerTransmissionCount = 1
			}
			m.markForRetransmission(packetNumber, ptoRetransmission, now)
			return
		}
	}
}

func (m *sentPacketManager) getRetransmissionMode() retransmissionTimeoutMode {
	if !m.loss.getLossTimeout().IsZero() {
		return lossMode
	}
	return ptoMode
}

func (m *sentPacketManager) invokeLossDetection(now time.Time) {
	if len(m.acked) != 0 {
		m.largestNewlyAcked = m.acked[len(m.acked)-1].number
	}
	detectionStats := m.loss.detectLosses(&m.unacked, now, &m.rtt, m.largestNewlyAcked, m.acked, &m.lost)
	if detectionStats.sentPacketsMaxSequenceReordering > m.stats.sentPacketsMaxSequenceReordering {
		m.stats.sentPacketsMaxSequenceReordering = detectionStats.sentPacketsMaxSequenceReordering
	}
	m.stats.sentPacketsNumBorderlineTimeReorderings += detectionStats.sentPacketsNumBorderlineTimeReorderings
	m.stats.totalLossDetectionResponseTime += detectionStats.totalLossDetectionResponseTime

	for _, packet := range m.lost {
		info := m.unacked.getTransmissionInfo(packet.number)
		m.stats.packetsLost++
		m.unacked.removeFromInFlight(info)
		m.markForRetransmission(packet.number, lossRetransmission, now)
	}
}

func (m *sentPacketManager) maybeUpdateRTT(largestAcked uint64, ackDelayTime time.Duration, ackReceiveTime time.Time) bool {
	if !m.unacked.isUnacked(largestAcked) {
		return false
	}
	info := m.unacked.getTransmissionInfo(largestAcked)
	if info.sent.IsZero() {
		return false
	}
	if info.state == notContributingRTT {
		return false
	}
	sendDelta := ackReceiveTime.Sub(info.sent)
	minRTTAvailable := m.rtt.minimum != 0
	m.rtt.updateRTT(sendDelta, ackDelayTime, ackReceiveTime)
	if !minRTTAvailable && m.rtt.minimum != 0 {
		m.loss.onMinRTTAvailable()
	}
	// The manager reports that an RTT sample was attempted even when
	// RttStats rejected the delta (for example a coarse clock reading).
	return true
}

func (m *sentPacketManager) timeUntilSend(now time.Time) time.Duration {
	if m.pendingTimerTransmissionCount > 0 {
		return 0
	}
	return m.pacing.timeUntilSend(now, m.unacked.bytesInFlight)
}

func (m *sentPacketManager) getRetransmissionTime(now time.Time) time.Time {
	if !m.unacked.hasInFlightPackets() && m.peerCompletedAddressValidation() {
		return time.Time{}
	}
	if m.pendingTimerTransmissionCount > 0 {
		return time.Time{}
	}
	switch m.getRetransmissionMode() {
	case lossMode:
		return m.loss.getLossTimeout()
	case ptoMode:
		space, earliestRightEdge := m.getEarliestPacketSentTimeForPTO()
		if earliestRightEdge.IsZero() {
			earliestRightEdge = now
		}
		if space == applicationData && m.consecutivePTO == 0 {
			firstApplicationInfo := m.unacked.getFirstInFlightTransmissionInfoOfSpace(applicationData)
			if firstApplicationInfo != nil {
				return later(now, later(
					firstApplicationInfo.sent.Add(m.probeTimeoutDelay(space)),
					earliestRightEdge.Add(scaleDelta(m.rtt.smoothedOrInitialRTT(), firstPTOSRTTMultiplier))))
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
	if m.rtt.smoothed == 0 {
		return m.backOffPTO(maxDelta(ptoMultiplierWithoutRTTSamples*m.rtt.initial, minHandshakeTimeout))
	}
	ptoDelay := m.rtt.smoothed + maxDelta(ptoRTTVarMultiplier*m.rtt.meanDeviation, alarmGranularity)
	if m.shouldAddMaxAckDelay(space) {
		ptoDelay += m.peerMaxAckDelay
	}
	return m.backOffPTO(ptoDelay)
}

// time.Duration is in nanoseconds, so saturate before applying the backoff.
func (m *sentPacketManager) backOffPTO(delay time.Duration) time.Duration {
	if m.consecutivePTO >= 63 || delay > infiniteDuration>>m.consecutivePTO {
		return infiniteDuration
	}
	return delay << m.consecutivePTO
}

func (m *sentPacketManager) estimateMaxPacketsInFlight(maxPacketLength int) uint64 {
	return m.pacing.sender.getCongestionWindow() / uint64(maxPacketLength)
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
		m.unacked.increaseLargestAcked(end - 1)
		m.lastAckFrame.largestAcked = end - 1
	}
	leastUnacked := m.unacked.least
	if end <= leastUnacked {
		return
	}
	// Bound work by locally tracked packets even when the peer's range
	// stretches back to the very first packet.
	start = maxBytes(start, leastUnacked)
	for {
		newlyAckedStart := start
		if m.ackedPacketsIter >= 0 {
			newlyAckedStart = maxBytes(start, m.lastAckFrame.packets[m.ackedPacketsIter].hi)
		}
		for acked := end - 1; acked >= newlyAckedStart; acked-- {
			m.acked = append(m.acked, ackedPacket{number: acked})
			if acked == firstSendingPacketNumber {
				break
			}
		}
		if m.ackedPacketsIter < 0 || start > m.lastAckFrame.packets[m.ackedPacketsIter].lo {
			return
		}
		end = minBytes(end, m.lastAckFrame.packets[m.ackedPacketsIter].lo)
		m.ackedPacketsIter--
		if start >= end {
			break
		}
	}
}

func (m *sentPacketManager) onAckFrameEnd(ackReceiveTime time.Time, ackDecryptedLevel encryptionLevel, ecnCounts *ecnCounts) ackResult {
	priorBytesInFlight := m.unacked.bytesInFlight
	ackedPacketNumberSpace := getPacketNumberSpace(ackDecryptedLevel)
	for i, j := 0, len(m.acked)-1; i < j; i, j = i+1, j-1 {
		m.acked[i], m.acked[j] = m.acked[j], m.acked[i]
	}
	for i := range m.acked {
		ackedPacket := &m.acked[i]
		info := m.unacked.getTransmissionInfo(ackedPacket.number)
		if !isAckable(info.state) {
			if info.state == packetAcked {
				continue
			}
			if info.state == neverSent {
				return unsentPacketsAcked
			}
			return unackablePacketsAcked
		}
		packetNumberSpace := getPacketNumberSpace(info.level)
		if ackedPacketNumberSpace != packetNumberSpace {
			return packetsAckedInWrongPacketNumberSpace
		}
		m.lastAckFrame.packets.add(ackedPacket.number)
		if info.level == handshake {
			m.handshakeAcked = true
		} else if info.level == earlyData {
			m.zeroRTTAcked = true
		} else if info.level == application {
			m.oneRTTAcked = true
		}

		updateMaxPacketNumber(&m.largestPacketPeerKnowsIsAcked, info.largestAcked)
		updateMaxPacketNumber(&m.largestPacketsPeerKnowsIsAcked[packetNumberSpace], info.largestAcked)
		if info.inFlight {
			ackedPacket.bytes = info.bytes
		} else {
			ackedPacket.spuriousLoss = info.state == packetLost
			m.largestNewlyAcked = ackedPacket.number
		}
		m.unacked.maybeUpdateLargestAckedOfPacketNumberSpace(packetNumberSpace, ackedPacket.number)
		m.markPacketHandled(ackedPacket.number, ackReceiveTime, m.lastAckFrame.ackDelayTime, ackedPacket.receiveTimestamp, info)
	}
	// TcpCubicSenderBytes declines ECT0 and ECT1, so ECN feedback is
	// retained in the ACK frame without feeding it to the sender.
	m.lastAckFrame.ecnCounters = nil
	if ecnCounts != nil {
		counts := *ecnCounts
		m.lastAckFrame.ecnCounters = &counts
	}
	ackedNewPacket := len(m.acked) != 0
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
	m.rtt.setInitialRTT(maxDelta(minUntrustedInitialRTT, minDelta(maxInitialRTT, rtt)))
}

func (m *sentPacketManager) getLargestAckedPacket(level encryptionLevel) uint64 {
	return m.unacked.getLargestAckedOfPacketNumberSpace(getPacketNumberSpace(level))
}

func (m *sentPacketManager) leastPacketAwaitedByPeer(level encryptionLevel) uint64 {
	largestAcked := m.getLargestAckedPacket(level)
	if largestAcked == noPacketNumber {
		return firstSendingPacketNumber
	}
	leastAwaited := largestAcked + 1
	leastUnacked := m.unacked.least
	if leastUnacked != noPacketNumber && leastUnacked < leastAwaited {
		leastAwaited = leastUnacked
	}
	return leastAwaited
}

func (m *sentPacketManager) getLargestPacketPeerKnowsIsAcked(level encryptionLevel) uint64 {
	return m.largestPacketsPeerKnowsIsAcked[getPacketNumberSpace(level)]
}

func (m *sentPacketManager) getNConsecutiveRetransmissionTimeoutDelay(numTimeouts int) time.Duration {
	var totalDelay time.Duration
	srtt := m.rtt.smoothedOrInitialRTT()
	numTLPs := numTimeouts
	if numTLPs > defaultMaxTailLossProbes {
		numTLPs = defaultMaxTailLossProbes
	}
	numTimeouts -= numTLPs
	if numTLPs > 0 {
		minProbe := minTailLossProbeTimeout
		if !m.unacked.hasMultipleInFlightPackets() {
			minProbe = scaleDelta(srtt, 1.5) + minRetransmissionTime/2
		}
		tlpDelay := maxDelta(2*srtt, minProbe)
		totalDelay += time.Duration(numTLPs) * tlpDelay
	}
	if numTimeouts == 0 {
		return totalDelay
	}

	retransmissionDelay := defaultRetransmissionTime
	if m.rtt.smoothed != 0 {
		retransmissionDelay = maxDelta(srtt+4*m.rtt.meanDeviation, minRetransmissionTime)
	}
	totalDelay += ((1 << numTimeouts) - 1) * retransmissionDelay
	return totalDelay
}

func (m *sentPacketManager) peerCompletedAddressValidation() bool {
	return m.handshakeFinished || m.handshakeAcked
}

func (m *sentPacketManager) isLessThanThreePTOs(timeout time.Duration) bool {
	return timeout < 3*m.ptoDelay()
}

func (m *sentPacketManager) ptoDelay() time.Duration {
	return m.probeTimeoutDelay(applicationData)
}

func (m *sentPacketManager) onApplicationLimited() {
	// TcpCubicSenderBytes::OnApplicationLimited is empty.
	m.pacing.onApplicationLimited()
}
