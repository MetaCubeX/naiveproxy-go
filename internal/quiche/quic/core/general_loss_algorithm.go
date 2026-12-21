// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/congestion_control/general_loss_algorithm.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

const defaultLossDelayShift = 2

func detectionResponseTime(rtt time.Duration, sendTime, detectionTime time.Time) float32 {
	if !detectionTime.After(sendTime) || rtt == 0 {
		return 1
	}
	sendToDetectionUS := float32(detectionTime.Sub(sendTime).Microseconds())
	return sendToDetectionUS / float32(rtt.Microseconds())
}

func getMaxRTT(rttStats *rttStats) time.Duration {
	return maxDelta(alarmGranularity, maxDelta(rttStats.previousSRTT, rttStats.latestRTT))
}

// The ORIG client retains GeneralLossAlgorithm's default time threshold
// and adaptive packet threshold. It sends neither ILD0..4 nor RUNT.
type generalLossAlgorithm struct {
	parent                           *uberLossAlgorithm
	lossDetectionTimeout             time.Time
	reorderingShift                  int32
	reorderingThreshold              uint64
	useAdaptiveReorderingThreshold   bool
	useAdaptiveTimeThreshold         bool
	usePacketThresholdForRuntPackets bool
	leastInFlight                    uint64
	packetNumberSpace                packetNumberSpace
}

func newGeneralLossAlgorithm() generalLossAlgorithm {
	return generalLossAlgorithm{
		reorderingShift:                  defaultLossDelayShift,
		reorderingThreshold:              defaultPacketReorderingThreshold,
		useAdaptiveReorderingThreshold:   true,
		usePacketThresholdForRuntPackets: true,
		leastInFlight:                    firstSendingPacketNumber,
		packetNumberSpace:                spaceCount,
	}
}

func (a *generalLossAlgorithm) detectLosses(unackedPackets *unackedPacketMap, now time.Time, rttStats *rttStats,
	largestNewlyAcked uint64, packetsAcked []ackedPacket, packetsLost *[]lostPacket) lossDetectionStats {
	var detectionStats lossDetectionStats

	a.lossDetectionTimeout = time.Time{}
	if len(packetsAcked) != 0 && a.leastInFlight != noPacketNumber && packetsAcked[0].packetNumber == a.leastInFlight {
		if packetsAcked[len(packetsAcked)-1].packetNumber == largestNewlyAcked &&
			a.leastInFlight+uint64(len(packetsAcked))-1 == largestNewlyAcked {
			a.leastInFlight = largestNewlyAcked + 1
			return detectionStats
		}
		for _, acked := range packetsAcked {
			if acked.packetNumber != a.leastInFlight {
				break
			}
			a.leastInFlight++
		}
	}

	maxRTT := getMaxRTT(rttStats)
	packetNumber := unackedPackets.leastUnacked
	if a.leastInFlight != noPacketNumber && a.leastInFlight >= packetNumber {
		if a.leastInFlight <= unackedPackets.largestSentPacket+1 {
			packetNumber = a.leastInFlight
		}
	}
	a.leastInFlight = noPacketNumber
	for i := packetNumber - unackedPackets.leastUnacked; i < uint64(unackedPackets.packets.Size()) &&
		packetNumber <= largestNewlyAcked; i, packetNumber = i+1, packetNumber+1 {
		info := unackedPackets.packets.At(int(i))
		if getPacketNumberSpace(info.encryptionLevel) != a.packetNumberSpace {
			continue
		}
		if !info.inFlight {
			continue
		}

		if a.parent != nil && largestNewlyAcked != packetNumber {
			a.parent.onReorderingDetected()
		}
		if largestNewlyAcked-packetNumber > detectionStats.sentPacketsMaxSequenceReordering {
			detectionStats.sentPacketsMaxSequenceReordering = largestNewlyAcked - packetNumber
		}

		skipPacketThresholdDetection := !a.usePacketThresholdForRuntPackets &&
			info.bytesSent > unackedPackets.getTransmissionInfo(largestNewlyAcked).bytesSent
		if !skipPacketThresholdDetection && largestNewlyAcked-packetNumber >= a.reorderingThreshold {
			*packetsLost = append(*packetsLost, lostPacket{packetNumber, info.bytesSent})
			detectionStats.totalLossDetectionResponseTime += detectionResponseTime(maxRTT, info.sentTime, now)
			continue
		}

		lossDelay := maxRTT + microseconds(maxRTT.Microseconds()>>a.reorderingShift)
		whenLost := info.sentTime.Add(lossDelay)
		if now.Before(whenLost) {
			if !now.Before(info.sentTime.Add(maxRTT).Add(microseconds(maxRTT.Microseconds() >> (a.reorderingShift + 1)))) {
				detectionStats.sentPacketsNumBorderlineTimeReorderings++
			}
			a.lossDetectionTimeout = whenLost
			if a.leastInFlight == noPacketNumber {
				a.leastInFlight = packetNumber
			}
			break
		}
		*packetsLost = append(*packetsLost, lostPacket{packetNumber, info.bytesSent})
		detectionStats.totalLossDetectionResponseTime += detectionResponseTime(maxRTT, info.sentTime, now)
	}
	if a.leastInFlight == noPacketNumber {
		a.leastInFlight = largestNewlyAcked + 1
	}
	return detectionStats
}

func (a *generalLossAlgorithm) getLossTimeout() time.Time {
	return a.lossDetectionTimeout
}

func (a *generalLossAlgorithm) spuriousLossDetected(unackedPackets *unackedPacketMap, rtt *rttStats,
	ackReceiveTime time.Time, packetNumber, previousLargestAcked uint64) {
	if a.useAdaptiveTimeThreshold && a.reorderingShift > 0 {
		timeNeeded := ackReceiveTime.Sub(unackedPackets.getTransmissionInfo(packetNumber).sentTime)
		maxRTT := maxDelta(rtt.previousSRTT, rtt.latestRTT)
		for maxRTT+microseconds(maxRTT.Microseconds()>>a.reorderingShift) < timeNeeded && a.reorderingShift > 0 {
			a.reorderingShift--
		}
	}
	if a.useAdaptiveReorderingThreshold {
		a.reorderingThreshold = maxBytes(a.reorderingThreshold, previousLargestAcked-packetNumber+1)
	}
}

func (a *generalLossAlgorithm) initialize(space packetNumberSpace, parent *uberLossAlgorithm) {
	a.parent = parent
	if a.packetNumberSpace < spaceCount {
		return
	}
	a.packetNumberSpace = space
}

func (a *generalLossAlgorithm) reset() {
	a.lossDetectionTimeout = time.Time{}
	a.leastInFlight = noPacketNumber
}
