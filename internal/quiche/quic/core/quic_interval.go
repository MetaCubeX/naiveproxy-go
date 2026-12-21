// Copyright (c) 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_interval.h in NaiveProxy v154.0.8037.49-5.

package core

// Offsets, stream IDs and packet numbers all use half-open intervals.
type interval struct{ lo, hi uint64 }

func (i interval) empty() bool { return i.lo >= i.hi }

func (i interval) length() uint64 {
	if i.empty() {
		return 0
	}
	return i.hi - i.lo
}

func (i interval) contains(value uint64) bool {
	return i.lo <= value && i.hi > value
}

func (i interval) containsInterval(other interval) bool {
	return !i.empty() && !other.empty() && i.lo <= other.lo && i.hi >= other.hi
}

func (i interval) intersects(other interval) bool {
	return !i.empty() && !other.empty() && i.lo < other.hi && i.hi > other.lo
}

func (i interval) intersectsWithOutput(other interval, out *interval) bool {
	if !i.intersects(other) {
		return false
	}
	if out != nil {
		*out = interval{maxBytes(i.lo, other.lo), minBytes(i.hi, other.hi)}
	}
	return true
}

func (i interval) separated(other interval) bool {
	if i.empty() || other.empty() {
		return true
	}
	return other.hi < i.lo || i.hi < other.lo
}

func (i *interval) spanningUnion(other interval) bool {
	if other.empty() {
		return false
	}
	if i.empty() {
		*i = other
		return true
	}
	modified := false
	if other.lo < i.lo {
		i.lo = other.lo
		modified = true
	}
	if other.hi > i.hi {
		i.hi = other.hi
		modified = true
	}
	return modified
}
