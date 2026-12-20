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
	latest        time.Duration
	minimum       time.Duration
	smoothed      time.Duration
	previous      time.Duration
	meanDeviation time.Duration
	initial       time.Duration
	lastUpdate    time.Time
}

func newRTTStats() rttStats {
	return rttStats{initial: initialRTT}
}

func (r *rttStats) expireSmoothedMetrics() {
	r.meanDeviation = maxDelta(r.meanDeviation, microseconds((r.smoothed - r.latest).Abs().Microseconds()))
	r.smoothed = maxDelta(r.smoothed, r.latest)
}

func (r *rttStats) updateRTT(sendDelta, ackDelay time.Duration, now time.Time) bool {
	if sendDelta == infiniteDuration || sendDelta.Microseconds() <= 0 {
		return false
	}

	r.lastUpdate = now
	// QUICHE computes the minimum before subtracting the ACK delay.
	sendDelta = sendDelta.Truncate(time.Microsecond)
	ackDelay = ackDelay.Truncate(time.Microsecond)
	if r.minimum == 0 || r.minimum > sendDelta {
		r.minimum = sendDelta
	}

	rttSample := sendDelta
	r.previous = r.smoothed
	if rttSample > ackDelay {
		if rttSample-r.minimum >= ackDelay {
			rttSample -= ackDelay
		}
	}
	r.latest = rttSample

	if r.smoothed == 0 {
		r.smoothed = rttSample
		r.meanDeviation = microseconds(rttSample.Microseconds() / 2)
	} else {
		// Round each float product before adding, as in UpdateRtt.
		// A fused multiply-add can change the truncated microsecond.
		// QuicTime::Delta rounds each operand of the smoothed RTT sum.
		r.meanDeviation = microseconds(int64(
			float32(rttOneMinusBeta*float32(r.meanDeviation.Microseconds())) +
				float32(rttBeta*float32((r.smoothed-rttSample).Abs().Microseconds()))))
		r.smoothed = scaleDelta(r.smoothed, float64(rttOneMinusAlpha)) +
			scaleDelta(rttSample, float64(rttAlpha))
	}
	return true
}

func (r *rttStats) smoothedOrInitialRTT() time.Duration {
	if r.smoothed == 0 {
		return r.initial
	}
	return r.smoothed
}

func (r *rttStats) setInitialRTT(initialRTT time.Duration) {
	if initialRTT.Microseconds() <= 0 {
		return
	}
	r.initial = initialRTT.Truncate(time.Microsecond)
}
