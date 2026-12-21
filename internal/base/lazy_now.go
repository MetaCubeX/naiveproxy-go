// Copyright 2018 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/task/common/lazy_now.cc in NaiveProxy v154.0.8037.49-5.

package base

import "time"

type lazyNow struct {
	value     time.Time
	tickClock func() time.Time
}

// Clear the clock after its first use. A zero time is a valid sample.
func (n *lazyNow) now() time.Time {
	if n.tickClock != nil {
		n.value = n.tickClock()
		n.tickClock = nil
	}
	return n.value
}
