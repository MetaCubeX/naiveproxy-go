// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_time.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

import (
	"math"
	"strconv"
	"time"
)

// QUICHE's time base in this build is a signed count of microseconds.
func microseconds(us int64) time.Duration { return time.Duration(us) * time.Microsecond }

func scaleDelta(lhs time.Duration, rhs float64) time.Duration {
	return microseconds(int64(math.Round(float64(lhs.Microseconds()) * rhs)))
}

func minDelta(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func maxDelta(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func minBytes(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

func maxBytes(a, b uint64) uint64 {
	if a > b {
		return a
	}
	return b
}

func earlier(a, b time.Time) time.Time {
	if a.IsZero() || !b.IsZero() && b.Before(a) {
		return b
	}
	return a
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// QuicAlarmMultiplexer::FireAlarms. The same deadline test applies to
// the read and write deadlines exposed by the Go stream interface.
func expired(deadline, timeNow time.Time) bool {
	return !deadline.IsZero() && !timeNow.Before(deadline)
}

// QuicTime::Delta::ToDebuggingValue uses integral units in error text.
func deltaDebuggingValue(d time.Duration) string {
	us := d.Microseconds()
	absoluteValue := us
	if absoluteValue < 0 {
		absoluteValue = -absoluteValue
	}
	if absoluteValue >= numMicrosPerSecond && absoluteValue%numMicrosPerSecond == 0 {
		return strconv.FormatInt(us/numMicrosPerSecond, 10) + "s"
	}
	if absoluteValue >= numMicrosPerMilli && absoluteValue%numMicrosPerMilli == 0 {
		return strconv.FormatInt(us/numMicrosPerMilli, 10) + "ms"
	}
	return strconv.FormatInt(us, 10) + "us"
}
