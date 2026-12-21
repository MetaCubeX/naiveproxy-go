// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/congestion_control/tcp_cubic_sender_bytes.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

const (
	maxBurstBytes       = 3 * defaultTCPMSS
	minCongestionWindow = 2 * defaultTCPMSS
	maxCongestionWindow = 2000 * defaultTCPMSS
)

// GetDefaultCongestionControlType selects kCubicBytes for Chromium's
// external flags. MIN4, SSLR and NPRR are server-only options.
type tcpCubicSenderBytes struct {
	hybridSlowStart            hybridSlowStart
	prr                        prrSender
	rttStats                   *rttStats
	stats                      *quicConnectionStats
	largestSentPacketNumber    uint64
	largestAckedPacketNumber   uint64
	largestSentAtLastCutback   uint64
	lastCutbackExitedSlowStart bool
	cubic                      cubicBytes
	congestionWindow           uint64
	slowstartThreshold         uint64
}

func newTCPCubicSenderBytes(rtt *rttStats, stats *quicConnectionStats) tcpCubicSenderBytes {
	return tcpCubicSenderBytes{
		stats:                    stats,
		rttStats:                 rtt,
		largestSentPacketNumber:  noPacketNumber,
		largestAckedPacketNumber: noPacketNumber,
		largestSentAtLastCutback: noPacketNumber,
		hybridSlowStart:          newHybridSlowStart(),
		cubic:                    newCubicBytes(),
		congestionWindow:         initialCongestionWindow * defaultTCPMSS,
		slowstartThreshold:       maxCongestionWindow,
	}
}

func (s *tcpCubicSenderBytes) onCongestionEvent(rttUpdated bool, priorInFlight uint64, eventTime time.Time, ackedPackets []ackedPacket, lostPackets []lostPacket) {
	if rttUpdated && s.inSlowStart() && s.hybridSlowStart.shouldExitSlowStart(
		s.rttStats.latestRTT, s.rttStats.minRTT, s.getCongestionWindow()/defaultTCPMSS) {
		s.exitSlowStart()
	}

	for _, lostPacket := range lostPackets {
		s.onPacketLost(lostPacket.packetNumber, uint64(lostPacket.bytesLost), priorInFlight)
	}
	for _, ackedPacket := range ackedPackets {
		s.onPacketAcked(ackedPacket.packetNumber, uint64(ackedPacket.bytesAcked), priorInFlight, eventTime)
	}
}

func (s *tcpCubicSenderBytes) onPacketAcked(ackedPacketNumber, ackedBytes, priorInFlight uint64, eventTime time.Time) {
	updateMaxPacketNumber(&s.largestAckedPacketNumber, ackedPacketNumber)
	if s.inRecovery() {
		s.prr.onPacketAcked(ackedBytes)
		return
	}

	s.maybeIncreaseCwnd(ackedPacketNumber, ackedBytes, priorInFlight, eventTime)
	if s.inSlowStart() {
		s.hybridSlowStart.onPacketAcked(ackedPacketNumber)
	}
}

func (s *tcpCubicSenderBytes) onPacketSent(_ time.Time, _ uint64, packetNumber, bytes uint64, isRetransmittable bool) {
	if s.inSlowStart() {
		s.stats.slowstartPacketsSent++
	}
	if !isRetransmittable {
		return
	}
	if s.inRecovery() {
		s.prr.onPacketSent(bytes)
	}

	s.largestSentPacketNumber = packetNumber
	s.hybridSlowStart.onPacketSent(packetNumber)
}

func (s *tcpCubicSenderBytes) canSend(bytesInFlight uint64) bool {
	if s.inRecovery() {
		return s.prr.canSend(s.getCongestionWindow(), bytesInFlight, s.getSlowStartThreshold())
	}
	if s.getCongestionWindow() > bytesInFlight {
		return true
	}
	return false
}

func (s *tcpCubicSenderBytes) pacingRate(_ uint64) bandwidth {
	srtt := s.rttStats.smoothedOrInitialRTT()
	rate := bandwidthFromBytesAndTimeDelta(s.getCongestionWindow(), srtt)
	if s.inSlowStart() {
		return rate.times(2)
	}
	return rate.times(1.25)
}

func (s *tcpCubicSenderBytes) bandwidthEstimate() bandwidth {
	srtt := s.rttStats.smoothedRTT
	if srtt == 0 {
		return 0
	}
	return bandwidthFromBytesAndTimeDelta(s.getCongestionWindow(), srtt)
}

func (s *tcpCubicSenderBytes) inSlowStart() bool {
	return s.getCongestionWindow() < s.getSlowStartThreshold()
}

func (s *tcpCubicSenderBytes) isCwndLimited(bytesInFlight uint64) bool {
	congestionWindow := s.getCongestionWindow()
	if bytesInFlight >= congestionWindow {
		return true
	}
	availableBytes := congestionWindow - bytesInFlight
	slowStartLimited := s.inSlowStart() && bytesInFlight > congestionWindow/2
	return slowStartLimited || availableBytes <= maxBurstBytes
}

func (s *tcpCubicSenderBytes) inRecovery() bool {
	return s.largestAckedPacketNumber != noPacketNumber &&
		s.largestSentAtLastCutback != noPacketNumber &&
		s.largestAckedPacketNumber <= s.largestSentAtLastCutback
}

func (s *tcpCubicSenderBytes) exitSlowStart() {
	s.slowstartThreshold = s.congestionWindow
}

func (s *tcpCubicSenderBytes) onPacketLost(packetNumber, lostBytes, priorInFlight uint64) {
	if s.largestSentAtLastCutback != noPacketNumber && packetNumber <= s.largestSentAtLastCutback {
		if s.lastCutbackExitedSlowStart {
			s.stats.slowstartPacketsLost++
			s.stats.slowstartBytesLost += lostBytes
		}
		return
	}

	s.stats.tcpLossEvents++
	s.lastCutbackExitedSlowStart = s.inSlowStart()
	if s.inSlowStart() {
		s.stats.slowstartPacketsLost++
	}

	s.prr.onPacketLost(priorInFlight)
	s.congestionWindow = s.cubic.congestionWindowAfterPacketLoss(s.congestionWindow)
	if s.congestionWindow < minCongestionWindow {
		s.congestionWindow = minCongestionWindow
	}
	s.slowstartThreshold = s.congestionWindow
	s.largestSentAtLastCutback = s.largestSentPacketNumber
}

func (s *tcpCubicSenderBytes) getCongestionWindow() uint64 {
	return s.congestionWindow
}

func (s *tcpCubicSenderBytes) getSlowStartThreshold() uint64 {
	return s.slowstartThreshold
}

func (s *tcpCubicSenderBytes) maybeIncreaseCwnd(_ uint64, ackedBytes, priorInFlight uint64, eventTime time.Time) {
	if !s.isCwndLimited(priorInFlight) {
		s.cubic.onApplicationLimited()
		return
	}
	if s.congestionWindow >= maxCongestionWindow {
		return
	}

	if s.inSlowStart() {
		s.congestionWindow += defaultTCPMSS
		return
	}

	s.congestionWindow = min(maxCongestionWindow,
		s.cubic.congestionWindowAfterAck(ackedBytes, s.congestionWindow, s.rttStats.minRTT, eventTime))
}
