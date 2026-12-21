// Copyright 2021 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/task/delayed_task_handle.cc and base/task/sequence_manager/delayed_task_handle_delegate.cc in NaiveProxy v154.0.8037.49-5.

package base

// DelayedTaskHandle owns the cancellation state of a task. A heap index
// of -1 means it has not been delayed or has already become runnable.
type DelayedTaskHandle struct {
	outer      *taskQueueImpl
	heapHandle int
	valid      bool
}

func (h *DelayedTaskHandle) IsValid() bool {
	if h == nil || h.outer == nil {
		return false
	}
	h.outer.mu.Lock()
	defer h.outer.mu.Unlock()
	return h.valid
}

func (h *DelayedTaskHandle) CancelTask() {
	if h == nil || h.outer == nil {
		return
	}
	q := h.outer
	q.mu.Lock()
	if !h.valid {
		q.mu.Unlock()
		return
	}
	h.valid = false
	updateWakeUp := h.heapHandle == 0
	if h.heapHandle >= 0 {
		q.removeCancelableTask(h.heapHandle)
	}
	q.mu.Unlock()
	if updateWakeUp {
		q.sequenceManager.controller.setNextDelayedDoWork()
	}
}
