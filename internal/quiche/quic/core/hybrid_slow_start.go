// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/congestion_control/hybrid_slow_start.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

const (
	hybridStartLowWindow           = 16
	hybridStartMinSamples          = 8
	hybridStartDelayFactorExp      = 3
	hybridStartDelayMinThresholdUS = 4000
	hybridStartDelayMaxThresholdUS = 16000
)

type hystartState int32

const (
	hystartNotFound hystartState = iota
	hystartDelay
)

type hybridSlowStart struct {
	started              bool
	hystartFound         hystartState
	lastSentPacketNumber uint64
	endPacketNumber      uint64
	rttSampleCount       uint32
	currentMinRTT        time.Duration
}

func newHybridSlowStart() hybridSlowStart {
	return hybridSlowStart{lastSentPacketNumber: noPacketNumber, endPacketNumber: noPacketNumber}
}

func (s *hybridSlowStart) onPacketAcked(ackedPacketNumber uint64) {
	if s.isEndOfRound(ackedPacketNumber) {
		s.started = false
	}
}

func (s *hybridSlowStart) onPacketSent(packetNumber uint64) {
	s.lastSentPacketNumber = packetNumber
}

func (s *hybridSlowStart) startReceiveRound(lastSent uint64) {
	s.endPacketNumber = lastSent
	s.currentMinRTT = 0
	s.rttSampleCount = 0
	s.started = true
}

func (s *hybridSlowStart) isEndOfRound(ack uint64) bool {
	return s.endPacketNumber == noPacketNumber || s.endPacketNumber <= ack
}

func (s *hybridSlowStart) shouldExitSlowStart(latestRTT, minRTT time.Duration, congestionWindow uint64) bool {
	if !s.started {
		s.startReceiveRound(s.lastSentPacketNumber)
	}

	if s.hystartFound != hystartNotFound {
		return true
	}

	s.rttSampleCount++
	if s.rttSampleCount <= hybridStartMinSamples {
		if s.currentMinRTT == 0 || s.currentMinRTT > latestRTT {
			s.currentMinRTT = latestRTT
		}
	}
	if s.rttSampleCount == hybridStartMinSamples {
		minRTTIncreaseThresholdUS := minRTT.Microseconds() >> hybridStartDelayFactorExp
		if minRTTIncreaseThresholdUS > hybridStartDelayMaxThresholdUS {
			minRTTIncreaseThresholdUS = hybridStartDelayMaxThresholdUS
		}
		if minRTTIncreaseThresholdUS < hybridStartDelayMinThresholdUS {
			minRTTIncreaseThresholdUS = hybridStartDelayMinThresholdUS
		}
		minRTTIncreaseThreshold := microseconds(minRTTIncreaseThresholdUS)
		if s.currentMinRTT > minRTT+minRTTIncreaseThreshold {
			s.hystartFound = hystartDelay
		}
	}
	return congestionWindow >= hybridStartLowWindow && s.hystartFound != hystartNotFound
}
