// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/socket_pool_additional_capacity.cc in NaiveProxy v154.0.8037.49-5.

package socket

import "math"

type socketPoolExpandability bool

const (
	uncapped socketPoolExpandability = false
	capped   socketPoolExpandability = true
)

// The proxy pool uses CreateEmpty, or Create(256*8) if randomization is
// enabled. The latter rejects capacities over 256, so capacity is always
// zero. The common allocation and release tests then cover every case.
func nextExpandabilityCommonImpl(socketsInUse, socketSoftCap int) socketPoolExpandability {
	if uint(socketSoftCap) > math.MaxUint16 {
		return capped
	}
	if uint(socketsInUse) > math.MaxUint16 {
		return capped
	}
	if socketsInUse > socketSoftCap {
		// LOAD_IGNORE_LIMITS may push this pool above the cap.
		return capped
	}
	if socketsInUse < socketSoftCap {
		return uncapped
	}
	return capped
}
