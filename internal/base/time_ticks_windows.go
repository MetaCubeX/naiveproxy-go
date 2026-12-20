//go:build windows

// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/time/time_win.cc in NaiveProxy v154.0.8037.49-5.

package base

import (
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32                  = syscall.NewLazyDLL("kernel32.dll")
	queryPerformanceFrequency = kernel32.NewProc("QueryPerformanceFrequency")
	queryPerformanceCounter   = kernel32.NewProc("QueryPerformanceCounter")
)

// NullTimeTicks maps Chromium's high-resolution clock origin to Go time.
// Only the initial sample needs an absolute counter value.
func NullTimeTicks() time.Time {
	var frequency, value int64
	if ok, _, _ := queryPerformanceFrequency.Call(uintptr(unsafe.Pointer(&frequency))); ok == 0 || frequency <= 0 {
		return time.Time{}
	}
	if ok, _, _ := queryPerformanceCounter.Call(uintptr(unsafe.Pointer(&value))); ok == 0 {
		return time.Time{}
	}
	return TimeTicksNow().Add(-qpcValueToTimeDelta(value, frequency))
}

func qpcValueToTimeDelta(qpcValue, ticksPerSecond int64) time.Duration {
	const qpcOverflowThreshold = 0x8637BD05AF7
	const microsecondsPerSecond = 1000000
	if qpcValue < qpcOverflowThreshold {
		return time.Duration(qpcValue*microsecondsPerSecond/ticksPerSecond) * time.Microsecond
	}
	wholeSeconds := qpcValue / ticksPerSecond
	leftoverTicks := qpcValue - wholeSeconds*ticksPerSecond
	return time.Duration(wholeSeconds*microsecondsPerSecond+leftoverTicks*microsecondsPerSecond/ticksPerSecond) * time.Microsecond
}
