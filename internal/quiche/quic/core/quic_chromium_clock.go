// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/platform/impl/quic_chromium_clock.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"time"

	"github.com/metacubex/naiveproxy-go/internal/base"
)

var chromiumClock quicChromiumClock

type quicChromiumClock struct{}

// Chromium uses the same clock for ApproximateNow and Now.
func (c quicChromiumClock) approximateNow() time.Time {
	return c.now()
}

func (quicChromiumClock) now() time.Time {
	return base.TimeTicksNow()
}

func (quicChromiumClock) wallNow() time.Time {
	return base.TimeNow()
}
