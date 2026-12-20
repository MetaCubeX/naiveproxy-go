// Copyright 2014 The Chromium Authors
// Copyright 2015 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/task/sequence_manager/task_queue_selector.{cc,h} in NaiveProxy v154.0.8037.49-5.

package base

// NaiveProxy creates one default priority queue. Each work queue set
// therefore has at most one candidate at the selected priority.
type taskQueueSelector struct {
	immediateStarvationCount int
}

func (s *taskQueueSelector) selectWorkQueueToService(q *taskQueueImpl) *workQueue {
	if q.immediateWorkQueue.tasks.Empty() && q.delayedWorkQueue.tasks.Empty() {
		return nil
	}
	queue := s.chooseWithPriority(q)
	if queue == &q.delayedWorkQueue && !q.immediateWorkQueue.tasks.Empty() {
		s.immediateStarvationCount++
	} else {
		s.immediateStarvationCount = 0
	}
	return queue
}

func (s *taskQueueSelector) chooseWithPriority(q *taskQueueImpl) *workQueue {
	const maxDelayedStarvationTasks = 3
	if s.immediateStarvationCount >= maxDelayedStarvationTasks {
		if !q.immediateWorkQueue.tasks.Empty() {
			return &q.immediateWorkQueue
		}
		return &q.delayedWorkQueue
	}
	return s.chooseImmediateOrDelayedTaskWithPriority(q)
}

func (s *taskQueueSelector) chooseImmediateOrDelayedTaskWithPriority(q *taskQueueImpl) *workQueue {
	immediate, delayed := &q.immediateWorkQueue, &q.delayedWorkQueue
	if !immediate.tasks.Empty() {
		if !delayed.tasks.Empty() {
			if immediate.tasks.Front().taskOrder.less(delayed.tasks.Front().taskOrder) {
				return immediate
			}
			return delayed
		}
		return immediate
	}
	return delayed
}
