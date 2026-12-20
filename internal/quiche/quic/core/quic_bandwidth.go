// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_bandwidth.h in NaiveProxy v154.0.8037.49-5.

package core

import (
	"math"
	"time"
)

// QuicBandwidth stores a nonnegative, signed bit rate.
type bandwidth int64

func bandwidthFromKBitsPerSecond(kBitsPerSecond int64) bandwidth {
	return bandwidth(kBitsPerSecond * 1000)
}

func bandwidthFromBytesAndTimeDelta(bytes uint64, delta time.Duration) bandwidth {
	if bytes == 0 {
		return 0
	}
	// A host duration shorter than the source clock tick would divide by zero.
	if delta.Microseconds() <= 0 {
		return 0
	}
	numMicroBits := int64(8 * bytes * numMicrosPerSecond)
	if numMicroBits < delta.Microseconds() {
		return 1
	}
	return bandwidth(numMicroBits / delta.Microseconds())
}

func (b bandwidth) transferTime(bytes uint64) time.Duration {
	if b == 0 {
		return 0
	}
	return microseconds(int64(bytes * 8 * numMicrosPerSecond / uint64(b)))
}

// operator*(QuicBandwidth, float) rounds after the float multiplication.
func (b bandwidth) times(factor float32) bandwidth {
	return bandwidth(math.Round(float64(float32(b) * factor)))
}
