// Copyright 2021 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/task/sequence_manager/delayed_task_handle_delegate.cc in NaiveProxy v154.0.8037.49-5.

package base

// The queue lock protects validity and heap membership. A handle can be
// canceled by the host as well as on the owning sequence.
type delayedTaskHandleDelegate struct {
	outer      *taskQueueImpl
	heapHandle int
	valid      bool
}

func (d *delayedTaskHandleDelegate) isValid() bool {
	if d.outer == nil {
		return false
	}
	d.outer.mu.Lock()
	defer d.outer.mu.Unlock()
	return d.valid
}

func (d *delayedTaskHandleDelegate) cancelTask() {
	q := d.outer
	if q == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if !d.valid {
		return
	}
	d.valid = false
	if d.heapHandle >= 0 {
		q.removeCancelableTask(d.heapHandle)
	}
}

func (d *delayedTaskHandleDelegate) setHeapHandle(index int) { d.heapHandle = index }
func (d *delayedTaskHandleDelegate) clearHeapHandle()        { d.heapHandle = -1 }

func (d *delayedTaskHandleDelegate) willRunTask() {
	d.valid = false
}
