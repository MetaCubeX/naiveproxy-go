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
	mu                sync.Mutex
	sequenceManager   *sequenceManagerImpl
	defaultTaskRunner SingleThreadTaskRunner
	unregistered      bool

	immediateIncomingQueue CircularDeque[task]
	delayedIncomingQueue   delayedIncomingQueue
	scheduledWakeUp        time.Time
	immediateWorkQueue     workQueue
	delayedWorkQueue       workQueue
}

// GuardedTaskPoster admits a post or rejects it after shutdown. The queue
// lock also covers insertion, so unregisterTaskQueue waits for every
// admitted post without a separate operations counter.
type guardedTaskPoster struct {
	outer *taskQueueImpl
}

func (p *guardedTaskPoster) postTask(posted postedTask) bool {
	Check(posted.callback != nil, "TaskQueueImpl: missing callback")
	q := p.outer
	q.mu.Lock()
	if q.unregistered {
		q.mu.Unlock()
		return false
	}
	shouldScheduleWork := q.postTask(posted)
	q.mu.Unlock()
	if shouldScheduleWork {
		q.sequenceManager.controller.scheduleWork()
	}
	return true
}

func (p *guardedTaskPoster) postCancelableTask(posted postedTask) *DelayedTaskHandle {
	handle := &DelayedTaskHandle{delegate: delayedTaskHandleDelegate{outer: p.outer, heapHandle: -1, valid: true}}
	posted.delayedTaskHandleDelegate = &handle.delegate
	if !p.postTask(posted) {
		return nil
	}
	return handle
}

func (r *TaskRunner) PostDelayedTask(callback func(), delay time.Duration) bool {
	return r.taskPoster.postTask(postedTask{callback: callback, delay: Nanoseconds(int64(delay))})
}

func (r *SingleThreadTaskRunner) PostCancelableDelayedTask(callback func(), delay time.Duration) *DelayedTaskHandle {
	return r.taskPoster.postCancelableTask(postedTask{callback: callback, delay: Nanoseconds(int64(delay))})
}

func newTaskQueueImpl(sequenceManager *sequenceManagerImpl) *taskQueueImpl {
	q := &taskQueueImpl{sequenceManager: sequenceManager}
	q.defaultTaskRunner.taskPoster.outer = q
	q.defaultTaskRunner.done = make(chan struct{})
	return q
}

// Host Call waits for its callback, so let the already runnable queues
// drain. Future delayed tasks lose their handles when the heap is dropped.
func (q *taskQueueImpl) unregisterTaskQueue() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.unregistered = true
	for _, pending := range q.delayedIncomingQueue {
		if d := pending.delayedTaskHandleDelegate; d != nil {
			d.valid = false
			d.clearHeapHandle()
		}
	}
	q.delayedIncomingQueue = nil
	q.setNextWakeUp(&lazyNow{tickClock: q.sequenceManager.nowTicks}, time.Time{})
}

// The caller schedules immediate work after dropping the queue lock.
func (q *taskQueueImpl) postTask(posted postedTask) bool {
	if !posted.isDelayed() {
		return q.postImmediateTaskImpl(posted)
	}
	q.postDelayedTaskImpl(posted)
	return false
}

func (q *taskQueueImpl) removeCancelableTask(heapHandle int) {
	if q.unregistered {
		return
	}
	heap.Remove(&q.delayedIncomingQueue, heapHandle)
	if heapHandle == 0 {
		q.updateWakeUp(&lazyNow{tickClock: q.sequenceManager.nowTicks})
	}
}

func (q *taskQueueImpl) postImmediateTaskImpl(posted postedTask) bool {
	// Generate and push under the same lock to preserve the order of
	// concurrent socket completions.
	sequenceNumber := q.sequenceManager.getNextSequenceNumber()
	wasImmediateIncomingQueueEmpty := q.immediateIncomingQueue.Empty()
	q.immediateIncomingQueue.PushBack(newTask(posted, sequenceNumber, sequenceNumber, time.Time{}))
	return wasImmediateIncomingQueueEmpty && q.immediateWorkQueue.tasks.Empty()
}

func (q *taskQueueImpl) postDelayedTaskImpl(posted postedTask) {
	// Client timers are armed on the owning sequence or before Run.
	// Host I/O workers only use PostTask.
	now := lazyNow{tickClock: q.sequenceManager.nowTicks}
	pendingTask := q.makeDelayedTask(posted, &now)
	q.pushOntoDelayedIncomingQueueFromMainThread(pendingTask, &now)
}

func (q *taskQueueImpl) pushOntoDelayedIncomingQueueFromMainThread(pendingTask task, lazyNow *lazyNow) {
	heap.Push(&q.delayedIncomingQueue, &pendingTask)
	q.updateWakeUp(lazyNow)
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

func (q *taskQueueImpl) moveReadyDelayedTasksToWorkQueue(lazyNow *lazyNow, enqueueOrder uint64) {
	for len(q.delayedIncomingQueue) != 0 {
		top := q.delayedIncomingQueue[0]
		if top.delayedRunTime.After(lazyNow.now()) {
			break
		}
		// Cancelable tasks are removed from the heap by CancelTask.
		readyTask := heap.Pop(&q.delayedIncomingQueue).(*task)
		readyTask.enqueueOrder = enqueueOrder
		q.delayedWorkQueue.tasks.PushBack(*readyTask)
	}
	q.updateWakeUp(lazyNow)
}

func (q *taskQueueImpl) makeDelayedTask(posted postedTask, lazyNow *lazyNow) task {
	sequenceNumber := q.sequenceManager.getNextSequenceNumber()
	delayedRunTime := lazyNow.now().Add(posted.delay)
	return newTask(posted, sequenceNumber, 0, delayedRunTime)
}

func (q *taskQueueImpl) updateWakeUp(lazyNow *lazyNow) {
	q.setNextWakeUp(lazyNow, q.getNextDesiredWakeUp())
}

func (q *taskQueueImpl) setNextWakeUp(lazyNow *lazyNow, wakeUp time.Time) {
	if q.scheduledWakeUp.Equal(wakeUp) {
		return
	}
	q.scheduledWakeUp = wakeUp
	q.sequenceManager.wakeUpQueue.setNextWakeUpForQueue(q, lazyNow, wakeUp)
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
	q[i].setHeapHandle(i)
	q[j].setHeapHandle(j)
}

func (q *delayedIncomingQueue) Push(value any) {
	t := value.(*task)
	t.setHeapHandle(len(*q))
	*q = append(*q, t)
}

func (q *delayedIncomingQueue) Pop() any {
	last := len(*q) - 1
	t := (*q)[last]
	(*q)[last] = nil
	*q = (*q)[:last]
	t.clearHeapHandle()
	return t
}
