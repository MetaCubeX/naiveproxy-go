// Copyright 2021 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/task/delayed_task_handle.cc in NaiveProxy v154.0.8037.49-5.

package base

// DelayedTaskHandle owns its delegate inline. A task refers to the same
// delegate until it runs or is discarded. The zero value is invalid.
type DelayedTaskHandle struct {
	delegate delayedTaskHandleDelegate
}

func (h *DelayedTaskHandle) IsValid() bool {
	return h != nil && h.delegate.isValid()
}

func (h *DelayedTaskHandle) CancelTask() {
	if h != nil {
		h.delegate.cancelTask()
	}
}
