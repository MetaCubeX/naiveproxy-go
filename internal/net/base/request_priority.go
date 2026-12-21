// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/request_priority.h in NaiveProxy v154.0.8037.49-5.

package base

type RequestPriority int

const (
	Throttled       RequestPriority = 0
	MinimumPriority                 = Throttled
	Idle            RequestPriority = 1
	Lowest          RequestPriority = 2
	DefaultPriority                 = Lowest
	Low             RequestPriority = 3
	Medium          RequestPriority = 4
	Highest         RequestPriority = 5
	MaximumPriority                 = Highest

	NumPriorities              = MaximumPriority + 1
	DefaultPriorityIncremental = true
)
