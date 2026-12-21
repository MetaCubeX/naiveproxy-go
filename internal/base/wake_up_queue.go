// Copyright 2021 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/task/sequence_manager/wake_up_queue.cc in NaiveProxy v154.0.8037.49-5.

package base

import "time"

// Only the default queue can wake this client's IO pump. Its scheduled
// wake-up is the sole heap entry while it has delayed work.
type wakeUpQueue struct {
	queue *taskQueueImpl
}

func (w *wakeUpQueue) setNextWakeUpForQueue(queue *taskQueueImpl, lazyNow *lazyNow, wakeUp time.Time) {
	if wakeUp.IsZero() {
		w.queue = nil
	} else {
		w.queue = queue
	}
	// TaskQueueImpl already filtered out unchanged deadlines.
	queue.sequenceManager.setNextWakeUp(lazyNow, wakeUp)
}

func (w *wakeUpQueue) moveReadyDelayedTasksToWorkQueues(lazyNow *lazyNow, enqueueOrder uint64) {
	if w.queue == nil || w.queue.scheduledWakeUp.After(lazyNow.now()) {
		return
	}
	// OnWakeUp moves every due task and updates this entry. There is no
	// throttler or second queue whose wake-up needs recomputing.
	w.queue.moveReadyDelayedTasksToWorkQueue(lazyNow, enqueueOrder)
}

func (w *wakeUpQueue) getNextDelayedWakeUp() time.Time {
	if w.queue == nil {
		return time.Time{}
	}
	return w.queue.scheduledWakeUp
}
