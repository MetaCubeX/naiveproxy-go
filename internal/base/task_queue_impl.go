// Copyright 2015 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/task/sequence_manager/task_queue_impl.cc in NaiveProxy v154.0.8037.49-5.

package base

import (
	"container/heap"
	"sync"
	"time"
)

// The client has a single default queue. The lock serializes host posts
// with task selection. No task or host callback runs under it.
type taskQueueImpl struct {
	mu              sync.Mutex
	sequenceManager *sequenceManagerImpl
	unregistered    bool

	immediateIncomingQueue CircularDeque[task]
	delayedIncomingQueue   delayedIncomingQueue
	immediateWorkQueue     workQueue
	delayedWorkQueue       workQueue
}

func (r *TaskRunner) PostDelayedTask(callback func(), delay time.Duration) bool {
	return r.taskQueue.postTask(postedTask{callback: callback, delay: Nanoseconds(int64(delay))})
}

func (r *SingleThreadTaskRunner) PostCancelableDelayedTask(callback func(), delay time.Duration) *DelayedTaskHandle {
	h := &DelayedTaskHandle{outer: r.taskQueue, heapHandle: -1, valid: true}
	if !r.taskQueue.postTask(postedTask{callback: callback, delay: Nanoseconds(int64(delay)), delayedTaskHandle: h}) {
		return nil
	}
	return h
}

func (q *taskQueueImpl) postTask(posted postedTask) bool {
	if posted.callback == nil {
		panic("TaskQueueImpl: missing callback")
	}
	q.mu.Lock()
	// GuardedTaskPoster rejects posts once shutdown has begun.
	if q.unregistered {
		q.mu.Unlock()
		return false
	}
	var shouldScheduleWork bool
	if !posted.isDelayed() {
		shouldScheduleWork = q.postImmediateTaskImpl(posted)
	} else {
		shouldScheduleWork = q.postDelayedTaskImpl(posted)
	}
	q.mu.Unlock()
	if shouldScheduleWork {
		if posted.isDelayed() {
			q.sequenceManager.controller.setNextDelayedDoWork()
		} else {
			q.sequenceManager.controller.scheduleWork()
		}
	}
	return true
}

func (q *taskQueueImpl) removeCancelableTask(heapHandle int) {
	heap.Remove(&q.delayedIncomingQueue, heapHandle)
}

func (q *taskQueueImpl) postImmediateTaskImpl(posted postedTask) bool {
	// Generate and push under the same lock to preserve the order of
	// concurrent socket completions.
	sequenceNumber := q.sequenceManager.getNextSequenceNumber()
	wasImmediateIncomingQueueEmpty := q.immediateIncomingQueue.Empty()
	q.immediateIncomingQueue.PushBack(newTask(posted, sequenceNumber, sequenceNumber, time.Time{}))
	return wasImmediateIncomingQueueEmpty && q.immediateWorkQueue.tasks.Empty()
}

func (q *taskQueueImpl) postDelayedTaskImpl(posted postedTask) bool {
	// Client timers are armed on the owning sequence or before Run.
	// Host I/O workers only use PostTask, so the cross-thread delayed
	// posting path in TaskQueueImpl is unused.
	pendingTask := q.makeDelayedTask(posted)
	return q.pushOntoDelayedIncomingQueueFromMainThread(pendingTask)
}

func (q *taskQueueImpl) pushOntoDelayedIncomingQueueFromMainThread(pendingTask task) bool {
	heap.Push(&q.delayedIncomingQueue, &pendingTask)
	// UpdateWakeUp only changes the pump's deadline for a new front.
	return q.delayedIncomingQueue[0] == &pendingTask
}

func (q *taskQueueImpl) reloadEmptyImmediateWorkQueue() {
	q.takeImmediateIncomingQueueTasks(&q.immediateWorkQueue.tasks)
}

func (q *taskQueueImpl) takeImmediateIncomingQueueTasks(queue *CircularDeque[task]) {
	*queue, q.immediateIncomingQueue = q.immediateIncomingQueue, *queue
}

func (q *taskQueueImpl) getNextDesiredWakeUp() time.Time {
	if len(q.delayedIncomingQueue) == 0 {
		return time.Time{}
	}
	return q.delayedIncomingQueue[0].delayedRunTime
}

func (q *taskQueueImpl) moveReadyDelayedTasksToWorkQueue(now time.Time, enqueueOrder uint64) {
	for len(q.delayedIncomingQueue) != 0 {
		top := q.delayedIncomingQueue[0]
		if top.delayedRunTime.After(now) {
			break
		}
		// Cancelable tasks are removed from the heap by CancelTask.
		readyTask := heap.Pop(&q.delayedIncomingQueue).(*task)
		readyTask.enqueueOrder = enqueueOrder
		q.delayedWorkQueue.tasks.PushBack(*readyTask)
	}
}

func (q *taskQueueImpl) makeDelayedTask(posted postedTask) task {
	sequenceNumber := q.sequenceManager.getNextSequenceNumber()
	delayedRunTime := q.sequenceManager.nowTicks().Add(posted.delay)
	return newTask(posted, sequenceNumber, 0, delayedRunTime)
}

// DelayedIncomingQueue uses Go's heap operations. Maintain Chromium's
// index on each move so a timer can be canceled without scanning the heap.
type delayedIncomingQueue []*task

func (q delayedIncomingQueue) Len() int { return len(q) }

func (q delayedIncomingQueue) Less(i, j int) bool {
	lhs, rhs := q[i], q[j]
	if lhs.delayedRunTime.Equal(rhs.delayedRunTime) {
		return lhs.sequenceNum < rhs.sequenceNum
	}
	return lhs.delayedRunTime.Before(rhs.delayedRunTime)
}

func (q delayedIncomingQueue) Swap(i, j int) {
	q[i], q[j] = q[j], q[i]
	if h := q[i].delayedTaskHandle; h != nil {
		h.heapHandle = i
	}
	if h := q[j].delayedTaskHandle; h != nil {
		h.heapHandle = j
	}
}

func (q *delayedIncomingQueue) Push(value any) {
	t := value.(*task)
	if h := t.delayedTaskHandle; h != nil {
		h.heapHandle = len(*q)
	}
	*q = append(*q, t)
}

func (q *delayedIncomingQueue) Pop() any {
	last := len(*q) - 1
	t := (*q)[last]
	(*q)[last] = nil
	*q = (*q)[:last]
	if h := t.delayedTaskHandle; h != nil {
		h.heapHandle = -1
	}
	return t
}
