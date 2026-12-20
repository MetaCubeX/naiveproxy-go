// Copyright 2015 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/task/sequence_manager/work_queue.cc in NaiveProxy v154.0.8037.49-5.

package base

// A single task queue owns one immediate and one delayed work queue.
type workQueue struct {
	tasks CircularDeque[task]
}

func (w *workQueue) takeTaskFromWorkQueue(queue *taskQueueImpl) task {
	pendingTask := w.tasks.Front()
	w.tasks.PopFront()
	if w.tasks.Empty() && w == &queue.immediateWorkQueue {
		queue.takeImmediateIncomingQueueTasks(&w.tasks)
	}
	return pendingTask
}
