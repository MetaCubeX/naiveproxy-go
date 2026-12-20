//go:build linux

// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go binding for base/time/time_now_posix.cc in NaiveProxy v154.0.8037.49-5.

package base

import (
	"syscall"
	"time"
	"unsafe"
)

// NullTimeTicks returns the zero of CLOCK_MONOTONIC on the Go timeline.
// Capture it once when starting a proxy. Normal samples use TimeTicksNow.
func NullTimeTicks() time.Time {
	const clockMonotonic = 1
	var ts syscall.Timespec
	if _, _, err := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockMonotonic, uintptr(unsafe.Pointer(&ts)), 0); err != 0 {
		return time.Time{}
	}
	return TimeTicksNow().Add(-Nanoseconds(ts.Nano()))
}
