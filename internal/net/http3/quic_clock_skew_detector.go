// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_clock_skew_detector.cc in NaiveProxy v154.0.8037.49-5.

package http3

import "time"

type quicClockSkewDetector struct {
	lastTicksTime, lastWallTime time.Time
}

func (d *quicClockSkewDetector) clockSkewDetected(ticksNow, wallNow time.Time) bool {
	ticksDelta := ticksNow.Sub(d.lastTicksTime)
	wallDelta := wallNow.Sub(d.lastWallTime)
	offset := wallDelta - ticksDelta
	d.lastWallTime = wallNow
	d.lastTicksTime = ticksNow

	if offset < time.Second {
		return false
	}
	return true
}
