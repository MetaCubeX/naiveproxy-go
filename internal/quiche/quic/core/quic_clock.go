// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_clock.h in NaiveProxy v154.0.8037.49-5.

package core

import "time"

// Transport times are monotonic. Only wallNow is comparable across clocks.
type quicClock interface {
	approximateNow() time.Time
	now() time.Time
	wallNow() time.Time
}
