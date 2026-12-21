// Copyright 2019 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/task/single_thread_task_executor.cc in NaiveProxy v154.0.8037.49-5.

package base

// SingleThreadTaskExecutor binds the default queue to one client's IO
// pump. The Go host runs the outer RunLoop on one goroutine.
type SingleThreadTaskExecutor struct {
	sequenceManager  sequenceManagerImpl
	defaultTaskQueue taskQueueImpl
	runner           SingleThreadTaskRunner
}

func NewSingleThreadTaskExecutor() *SingleThreadTaskExecutor {
	e := &SingleThreadTaskExecutor{}
	e.sequenceManager.nowTicks = TimeTicksNow
	e.sequenceManager.nextSequenceNumber = 2 // EnqueueOrder::kFirst
	e.sequenceManager.setDefaultTaskQueue(&e.defaultTaskQueue)
	e.sequenceManager.bindToMessagePump(newMessagePump())
	e.runner.taskPoster.outer = &e.defaultTaskQueue
	e.runner.done = make(chan struct{})
	return e
}

func (e *SingleThreadTaskExecutor) TaskRunner() *SingleThreadTaskRunner {
	return &e.runner
}
