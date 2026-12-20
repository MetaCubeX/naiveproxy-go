// Copyright 2021 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/task/sequence_manager/task_order.cc in NaiveProxy v154.0.8037.49-5.

package base

import "time"

type taskOrder struct {
	enqueueOrder   uint64
	delayedRunTime time.Time
	sequenceNum    int32
}

func (a taskOrder) less(b taskOrder) bool {
	if a.enqueueOrder != b.enqueueOrder {
		return a.enqueueOrder < b.enqueueOrder
	}
	if !a.delayedRunTime.Equal(b.delayedRunTime) {
		return a.delayedRunTime.Before(b.delayedRunTime)
	}
	// Compare the difference to support integer roll-over.
	return a.sequenceNum-b.sequenceNum < 0
}
