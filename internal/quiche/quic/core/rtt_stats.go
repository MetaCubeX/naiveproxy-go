// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/congestion_control/rtt_stats.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

const (
	rttAlpha         = float32(0.125)
	rttOneMinusAlpha = 1 - rttAlpha
	rttBeta          = float32(0.25)
	rttOneMinusBeta  = 1 - rttBeta
)

type rttStats struct {
	latestRTT      time.Duration
	minRTT         time.Duration
	smoothedRTT    time.Duration
	previousSRTT   time.Duration
	meanDeviation  time.Duration
	initialRTT     time.Duration
	lastUpdateTime time.Time
}

func newRTTStats() rttStats {
	return rttStats{initialRTT: initialRTT}
}

func (r *rttStats) expireSmoothedMetrics() {
	r.meanDeviation = maxDelta(r.meanDeviation, microseconds((r.smoothedRTT - r.latestRTT).Abs().Microseconds()))
	r.smoothedRTT = maxDelta(r.smoothedRTT, r.latestRTT)
}

func (r *rttStats) updateRTT(sendDelta, ackDelay time.Duration, now time.Time) bool {
	if sendDelta == infiniteDuration || sendDelta.Microseconds() <= 0 {
		return false
	}

	r.lastUpdateTime = now
	// QUICHE computes the minimum before subtracting the ACK delay.
	sendDelta = sendDelta.Truncate(time.Microsecond)
	ackDelay = ackDelay.Truncate(time.Microsecond)
	if r.minRTT == 0 || r.minRTT > sendDelta {
		r.minRTT = sendDelta
	}

	rttSample := sendDelta
	r.previousSRTT = r.smoothedRTT
	if rttSample > ackDelay {
		if rttSample-r.minRTT >= ackDelay {
			rttSample -= ackDelay
		}
	}
	r.latestRTT = rttSample

	if r.smoothedRTT == 0 {
		r.smoothedRTT = rttSample
		r.meanDeviation = microseconds(rttSample.Microseconds() / 2)
	} else {
		// Round each float product before adding, as in UpdateRtt.
		// A fused multiply-add can change the truncated microsecond.
		// QuicTime::Delta rounds each operand of the smoothed RTT sum.
		r.meanDeviation = microseconds(int64(
			float32(rttOneMinusBeta*float32(r.meanDeviation.Microseconds())) +
				float32(rttBeta*float32((r.smoothedRTT-rttSample).Abs().Microseconds()))))
		r.smoothedRTT = scaleDelta(r.smoothedRTT, float64(rttOneMinusAlpha)) +
			scaleDelta(rttSample, float64(rttAlpha))
	}
	return true
}

func (r *rttStats) smoothedOrInitialRTT() time.Duration {
	if r.smoothedRTT == 0 {
		return r.initialRTT
	}
	return r.smoothedRTT
}

func (r *rttStats) setInitialRTT(initialRTT time.Duration) {
	if initialRTT.Microseconds() <= 0 {
		return
	}
	r.initialRTT = initialRTT.Truncate(time.Microsecond)
}
