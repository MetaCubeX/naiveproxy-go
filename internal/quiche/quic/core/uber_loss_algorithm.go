// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/congestion_control/uber_loss_algorithm.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

type uberLossAlgorithm struct {
	generalLossAlgorithms [spaceCount]generalLossAlgorithm
	minRTTAvailable       bool
	reorderHappened       bool
}

func newUberLossAlgorithm() *uberLossAlgorithm {
	a := &uberLossAlgorithm{}
	for i := initialData; i < spaceCount; i++ {
		a.generalLossAlgorithms[i] = newGeneralLossAlgorithm()
		a.generalLossAlgorithms[i].initialize(i, a)
	}
	return a
}

func (a *uberLossAlgorithm) detectLosses(unackedPackets *unackedPacketMap, now time.Time, rttStats *rttStats,
	_ uint64, packetsAcked []ackedPacket, packetsLost *[]lostPacket) lossDetectionStats {
	var overallStats lossDetectionStats

	for i := initialData; i < spaceCount; i++ {
		largestAcked := unackedPackets.getLargestAckedOfPacketNumberSpace(i)
		if largestAcked == noPacketNumber || unackedPackets.leastUnacked > largestAcked {
			continue
		}
		stats := a.generalLossAlgorithms[i].detectLosses(unackedPackets, now, rttStats, largestAcked, packetsAcked, packetsLost)
		overallStats.sentPacketsMaxSequenceReordering = maxBytes(overallStats.sentPacketsMaxSequenceReordering, stats.sentPacketsMaxSequenceReordering)
		overallStats.sentPacketsNumBorderlineTimeReorderings += stats.sentPacketsNumBorderlineTimeReorderings
		overallStats.totalLossDetectionResponseTime += stats.totalLossDetectionResponseTime
	}
	return overallStats
}

func (a *uberLossAlgorithm) getLossTimeout() time.Time {
	var lossTimeout time.Time
	for i := initialData; i < spaceCount; i++ {
		timeout := a.generalLossAlgorithms[i].getLossTimeout()
		if lossTimeout.IsZero() {
			lossTimeout = timeout
			continue
		}
		if !timeout.IsZero() {
			lossTimeout = earlier(lossTimeout, timeout)
		}
	}
	return lossTimeout
}

// The client installs no LossDetectionTuner. MaybeStartTuning returns
// immediately once the signal has been recorded.
func (a *uberLossAlgorithm) onMinRTTAvailable() {
	a.minRTTAvailable = true
}

func (a *uberLossAlgorithm) spuriousLossDetected(unackedPackets *unackedPacketMap, rtt *rttStats, ackReceiveTime time.Time, packetNumber, previousLargestAcked uint64) {
	space := unackedPackets.getPacketNumberSpace(packetNumber)
	a.generalLossAlgorithms[space].spuriousLossDetected(unackedPackets, rtt, ackReceiveTime, packetNumber, previousLargestAcked)
}

// Chromium installs no LossDetectionTuner on this client.
func (a *uberLossAlgorithm) onReorderingDetected() {
	a.reorderHappened = true
}

func (a *uberLossAlgorithm) resetLossDetection(space packetNumberSpace) {
	if space >= spaceCount {
		return
	}
	a.generalLossAlgorithms[space].reset()
}
