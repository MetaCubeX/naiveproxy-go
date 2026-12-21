// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/task/task_runner.cc in NaiveProxy v154.0.8037.49-5.

package base

// TaskRunner posts work to the default TaskQueueImpl. Post* methods
// never run the callback synchronously.
type TaskRunner struct {
	taskPoster guardedTaskPoster
}

func (r *TaskRunner) PostTask(task func()) bool {
	return r.PostDelayedTask(task, 0)
}
