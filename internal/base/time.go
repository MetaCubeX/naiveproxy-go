// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/time/time.{h,cc} and time_now_posix.cc in NaiveProxy v154.0.8037.49-5.

package base

import "time"

// Nanoseconds converts to the whole microseconds stored by TimeDelta.
func Nanoseconds(n int64) time.Duration {
	return time.Duration(n).Truncate(time.Microsecond)
}

// TimeNow returns a wall clock value without a monotonic reading.
func TimeNow() time.Time {
	return time.Now().Truncate(time.Microsecond)
}

// TimeTicks has an unspecified, shared origin. Truncate each sample before
// subtracting it from a second one. Truncate on time.Time itself would
// discard its monotonic reading and expose timers to wall clock changes.
var timeTicksOrigin = time.Now()

func TimeTicksNow() time.Time {
	return timeTicksOrigin.Add(Nanoseconds(time.Since(timeTicksOrigin).Nanoseconds()))
}
