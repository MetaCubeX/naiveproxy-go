// Copyright 2018 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/task/sequence_manager/tasks.{h,cc} in NaiveProxy v154.0.8037.49-5.

package base

import "time"

// The default IO queue only posts relative delays with kFlexibleNoSooner.
// Wake-up alignment is disabled. Every task has the same leeway, so ordering
// by latest_delayed_run_time() is equivalent to ordering by delayedRunTime.
type postedTask struct {
	callback                  func()
	delay                     time.Duration
	delayedTaskHandleDelegate *delayedTaskHandleDelegate
}

func (p postedTask) isDelayed() bool { return p.delay != 0 }

type task struct {
	callback func()
	taskOrder
	delayedTaskHandleDelegate *delayedTaskHandleDelegate
}

func newTask(posted postedTask, sequenceOrder, enqueueOrder uint64, delayedRunTime time.Time) task {
	return task{
		callback: posted.callback,
		taskOrder: taskOrder{
			enqueueOrder:   enqueueOrder,
			delayedRunTime: delayedRunTime,
			sequenceNum:    int32(sequenceOrder),
		},
		delayedTaskHandleDelegate: posted.delayedTaskHandleDelegate,
	}
}

func (t *task) setHeapHandle(index int) {
	if d := t.delayedTaskHandleDelegate; d != nil {
		d.setHeapHandle(index)
	}
}

func (t *task) clearHeapHandle() {
	if d := t.delayedTaskHandleDelegate; d != nil {
		d.clearHeapHandle()
	}
}

// A cancellation after promotion invalidates the handle without
// removing the task from the work queue.
func (t *task) willRunTask() bool {
	if d := t.delayedTaskHandleDelegate; d != nil {
		if !d.valid {
			return false
		}
		d.willRunTask()
	}
	return true
}
