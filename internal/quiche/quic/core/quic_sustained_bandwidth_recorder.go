// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_sustained_bandwidth_recorder.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

// The zero value corresponds to QuicSustainedBandwidthRecorder().
type sustainedBandwidthRecorder struct {
	hasEstimate                              bool
	isRecording                              bool
	bandwidthEstimateRecordedDuringSlowStart bool
	bandwidthEstimate                        bandwidth
	maxBandwidthEstimate                     bandwidth
	maxBandwidthTimestamp                    int64
	startTime                                time.Time
}

func (r *sustainedBandwidthRecorder) recordEstimate(inRecovery, inSlowStart bool, estimate bandwidth, estimateTime, wallTime time.Time, srtt time.Duration) {
	if inRecovery {
		r.isRecording = false
		return
	}

	if !r.isRecording {
		r.startTime = estimateTime
		r.isRecording = true
		return
	}

	if estimateTime.Sub(r.startTime) >= 3*srtt {
		r.hasEstimate = true
		r.bandwidthEstimateRecordedDuringSlowStart = inSlowStart
		r.bandwidthEstimate = estimate
	}

	if estimate > r.maxBandwidthEstimate {
		r.maxBandwidthEstimate = estimate
		r.maxBandwidthTimestamp = wallTime.Unix()
	}
}
