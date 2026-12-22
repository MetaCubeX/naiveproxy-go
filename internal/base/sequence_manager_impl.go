// Copyright 2018 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/task/sequence_manager/sequence_manager_impl.cc in NaiveProxy v154.0.8037.49-5.

package base

import "time"

// SingleThreadTaskExecutor creates only the default task queue. Its lock
// also protects the sequence number shared by posts and delayed groups.
type sequenceManagerImpl struct {
	defaultTaskQueue   *taskQueueImpl
	selector           taskQueueSelector
	wakeUpQueue        wakeUpQueue
	controller         threadControllerWithMessagePumpImpl
	nowTicks           func() time.Time
	nextSequenceNumber uint64
}

func createUnboundSequenceManager() *sequenceManagerImpl {
	// The embedded controller is unbound until BindToMessagePump.
	return newSequenceManagerImpl()
}

func newSequenceManagerImpl() *sequenceManagerImpl {
	m := &sequenceManagerImpl{
		nowTicks:           TimeTicksNow,
		nextSequenceNumber: 2, // EnqueueOrder::kFirst
	}
	m.controller.taskSource = m
	return m
}

func (m *sequenceManagerImpl) bindToMessagePump(pump *messagePump) {
	m.controller.bindToCurrentThread(pump)
}

func (m *sequenceManagerImpl) reloadEmptyWorkQueues() {
	q := m.defaultTaskQueue
	if q.immediateWorkQueue.tasks.Empty() && !q.immediateIncomingQueue.Empty() {
		q.reloadEmptyImmediateWorkQueue()
	}
}

func (m *sequenceManagerImpl) moveReadyDelayedTasksToWorkQueues(lazyNow *lazyNow) {
	delayedTaskGroupEnqueueOrder := m.getNextSequenceNumber()
	m.wakeUpQueue.moveReadyDelayedTasksToWorkQueues(lazyNow, delayedTaskGroupEnqueueOrder)
}

func (m *sequenceManagerImpl) setNextWakeUp(lazyNow *lazyNow, wakeUp time.Time) {
	nextWakeUp := m.adjustWakeUp(wakeUp, lazyNow)
	if nextWakeUp.immediate {
		m.controller.scheduleWork()
	} else {
		m.controller.setNextDelayedDoWork()
	}
}

func (m *sequenceManagerImpl) selectNextTaskImpl(lazyNow *lazyNow) func() {
	m.reloadEmptyWorkQueues()
	m.moveReadyDelayedTasksToWorkQueues(lazyNow)

	q := m.defaultTaskQueue
	workQueue := m.selector.selectWorkQueueToService(q)
	if workQueue == nil {
		return nil
	}
	pendingTask := workQueue.takeTaskFromWorkQueue(q)
	if !pendingTask.willRunTask() {
		// The invalidated task still occupies its turn.
		return func() {}
	}
	return pendingTask.callback
}

func (m *sequenceManagerImpl) getPendingWakeUp(lazyNow *lazyNow) nextWorkInfo {
	q := m.defaultTaskQueue
	if !q.immediateWorkQueue.tasks.Empty() || !q.delayedWorkQueue.tasks.Empty() {
		return nextWorkInfo{immediate: true}
	}
	m.reloadEmptyWorkQueues()
	if !q.immediateWorkQueue.tasks.Empty() {
		return nextWorkInfo{immediate: true}
	}
	return m.adjustWakeUp(m.wakeUpQueue.getNextDelayedWakeUp(), lazyNow)
}

func (m *sequenceManagerImpl) adjustWakeUp(wakeUp time.Time, lazyNow *lazyNow) nextWorkInfo {
	if wakeUp.IsZero() {
		return nextWorkInfo{}
	}
	now := lazyNow.now()
	if !now.Before(wakeUp) {
		return nextWorkInfo{immediate: true}
	}
	return nextWorkInfo{delayedRunTime: wakeUp, recentNow: now}
}

func (m *sequenceManagerImpl) getNextSequenceNumber() uint64 {
	n := m.nextSequenceNumber
	m.nextSequenceNumber++
	return n
}

func (m *sequenceManagerImpl) setDefaultTaskQueue(q *taskQueueImpl) {
	m.defaultTaskQueue = q
}

func (m *sequenceManagerImpl) createTaskQueue() *taskQueueImpl {
	return newTaskQueueImpl(m)
}
