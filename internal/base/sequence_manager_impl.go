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
	controller         threadControllerWithMessagePumpImpl
	nowTicks           func() time.Time
	nextSequenceNumber uint64
}

func (m *sequenceManagerImpl) setDefaultTaskQueue(q *taskQueueImpl) {
	m.defaultTaskQueue = q
	q.sequenceManager = m
}

func (m *sequenceManagerImpl) bindToMessagePump(pump *messagePump) {
	m.controller.taskSource = m
	m.controller.bindToCurrentThread(pump)
}

func (m *sequenceManagerImpl) reloadEmptyWorkQueues() {
	q := m.defaultTaskQueue
	if q.immediateWorkQueue.tasks.Empty() && !q.immediateIncomingQueue.Empty() {
		q.reloadEmptyImmediateWorkQueue()
	}
}

func (m *sequenceManagerImpl) moveReadyDelayedTasksToWorkQueues() {
	delayedTaskGroupEnqueueOrder := m.getNextSequenceNumber()
	// WakeUpQueue has a single entry. One clock sample and one enqueue
	// order cover all tasks made ready by this wake-up.
	q := m.defaultTaskQueue
	if len(q.delayedIncomingQueue) != 0 {
		now := m.nowTicks()
		if !q.getNextDesiredWakeUp().After(now) {
			q.moveReadyDelayedTasksToWorkQueue(now, delayedTaskGroupEnqueueOrder)
		}
	}
}

func (m *sequenceManagerImpl) selectNextTaskImpl() func() {
	m.reloadEmptyWorkQueues()
	m.moveReadyDelayedTasksToWorkQueues()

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

func (m *sequenceManagerImpl) getPendingWakeUp() nextWorkInfo {
	q := m.defaultTaskQueue
	if !q.immediateWorkQueue.tasks.Empty() || !q.delayedWorkQueue.tasks.Empty() {
		return nextWorkInfo{immediate: true}
	}
	m.reloadEmptyWorkQueues()
	if !q.immediateWorkQueue.tasks.Empty() {
		return nextWorkInfo{immediate: true}
	}
	return m.adjustWakeUp(q.getNextDesiredWakeUp())
}

func (m *sequenceManagerImpl) adjustWakeUp(wakeUp time.Time) nextWorkInfo {
	if wakeUp.IsZero() {
		return nextWorkInfo{}
	}
	now := m.nowTicks()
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
