// Copyright 2018 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/task/sequence_manager/thread_controller_with_message_pump_impl.cc in NaiveProxy v154.0.8037.49-5.

package base

import "time"

func capAtOneDay(nextRunTime, now time.Time) time.Time {
	if limit := now.Add(24 * time.Hour); limit.Before(nextRunTime) {
		return limit
	}
	return nextRunTime
}

type threadControllerWithMessagePumpImpl struct {
	workDeduplicator workDeduplicator
	taskSource       *sequenceManagerImpl
	pump             *messagePump
}

func (c *threadControllerWithMessagePumpImpl) bindToCurrentThread(pump *messagePump) {
	c.pump = pump
	if c.workDeduplicator.bindToCurrentThread() {
		c.pump.scheduleWork()
	}
}

func (c *threadControllerWithMessagePumpImpl) scheduleWork() {
	if c.workDeduplicator.onWorkRequested() {
		c.pump.scheduleWork()
	}
}

func (c *threadControllerWithMessagePumpImpl) setNextDelayedDoWork() {
	if !c.workDeduplicator.onDelayedWorkRequested() {
		return
	}
	// The pump owns the Go timer. Wake it to recompute the deadline.
	c.pump.scheduleWork()
}

func (c *threadControllerWithMessagePumpImpl) doWork() nextWorkInfo {
	// Keep the wake-up decision atomic with respect to a host changing
	// the front of the delayed queue. DoWorkImpl releases the lock to run
	// the selected callback.
	q := c.taskSource.defaultTaskQueue
	q.mu.Lock()
	c.workDeduplicator.onWorkStarted()
	continuationLazyNow := lazyNow{tickClock: c.taskSource.nowTicks}
	next := c.doWorkImpl(&continuationLazyNow)
	immediate := c.workDeduplicator.didCheckForMoreWork(next.immediate)
	q.mu.Unlock()
	if immediate {
		return nextWorkInfo{immediate: true}
	}
	if next.delayedRunTime.IsZero() {
		return next
	}
	next.delayedRunTime = capAtOneDay(next.delayedRunTime, next.recentNow)
	return next
}

// The default IO executor runs one task per DoWork with no nested run
// loops. Return to the pump only after the callback stack has unwound.
func (c *threadControllerWithMessagePumpImpl) doWorkImpl(continuationLazyNow *lazyNow) nextWorkInfo {
	q := c.taskSource.defaultTaskQueue
	lazyNowSelectTask := lazyNow{tickClock: c.taskSource.nowTicks}
	selectedTask := c.taskSource.selectNextTaskImpl(&lazyNowSelectTask)
	if selectedTask != nil {
		q.mu.Unlock()
		selectedTask()
		q.mu.Lock()
	}
	c.workDeduplicator.willCheckForMoreWork()
	next := c.taskSource.getPendingWakeUp(continuationLazyNow)
	next.quit = q.unregistered && !next.immediate
	return next
}
