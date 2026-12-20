// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/request_priority.h in NaiveProxy v154.0.8037.49-5.

package spdy

type Priority int

const (
	Throttled Priority = iota
	Idle
	Lowest
	Low
	Medium
	Highest
	MinimumPriority            = Throttled
	DefaultPriority            = Lowest
	MaximumPriority            = Highest
	DefaultPriorityIncremental = true
)

func (p Priority) Valid() bool { return p >= MinimumPriority && p <= MaximumPriority }
