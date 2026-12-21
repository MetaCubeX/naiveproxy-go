// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/timer/timer.cc in NaiveProxy v154.0.8037.49-5.

package base

import "time"

// A timer belongs to one sequence. Start takes the current task runner
// explicitly because the Go host has no thread-local default. As in TimerBase,
// the bound callback is reused. Do not copy a timer after its first Start.
type timerBase struct {
	taskRunner        *SingleThreadTaskRunner
	delayedTaskHandle *DelayedTaskHandle
}

func (t *timerBase) IsRunning() bool { return t.delayedTaskHandle.IsValid() }

func (t *timerBase) abandonScheduledTask() {
	t.delayedTaskHandle.CancelTask()
	t.delayedTaskHandle = nil
}

// The current timer supplies DelayTimerBase's virtual methods. Only the
// bound callback survives Start, including across resets.
type delayTimer interface {
	ensureNonNullUserTask()
	runUserTask()
}

type delayTimerBase struct {
	timerBase
	delay         time.Duration
	timerCallback func()
}

func (t *delayTimerBase) GetCurrentDelay() time.Duration { return t.delay }

func (t *delayTimerBase) startInternal(timer delayTimer, runner *SingleThreadTaskRunner, delay time.Duration) {
	t.taskRunner = runner
	t.delay = Nanoseconds(int64(delay))
	t.reset(timer)
}

func (t *delayTimerBase) reset(timer delayTimer) {
	timer.ensureNonNullUserTask()
	t.abandonScheduledTask()
	t.scheduleNewTask(timer, t.delay)
}

func (t *delayTimerBase) scheduleNewTask(timer delayTimer, delay time.Duration) {
	if delay < 0 {
		delay = 0
	}
	if t.timerCallback == nil {
		t.timerCallback = timer.runUserTask
	}
	t.delayedTaskHandle = t.taskRunner.PostCancelableDelayedTask(t.timerCallback, delay)
}

type OneShotTimer struct {
	delayTimerBase
	userTask func()
}

func (t *OneShotTimer) Start(runner *SingleThreadTaskRunner, delay time.Duration, userTask func()) {
	t.userTask = userTask
	t.startInternal(t, runner, delay)
}

func (t *OneShotTimer) Stop() {
	t.abandonScheduledTask()
	t.onStop()
}

func (t *OneShotTimer) onStop() { t.userTask = nil }

func (t *OneShotTimer) runUserTask() {
	task := t.userTask
	t.Stop()
	task()
}

func (t *OneShotTimer) ensureNonNullUserTask() {
	Check(t.userTask != nil, "OneShotTimer: missing callback")
}

type RepeatingTimer struct {
	delayTimerBase
	userTask func()
}

func (t *RepeatingTimer) Start(runner *SingleThreadTaskRunner, delay time.Duration, userTask func()) {
	t.userTask = userTask
	t.startInternal(t, runner, delay)
}

func (t *RepeatingTimer) Stop() { t.abandonScheduledTask() }

func (t *RepeatingTimer) runUserTask() {
	task := t.userTask
	t.scheduleNewTask(t, t.GetCurrentDelay())
	task()
}

// RepeatingTimer uses DCHECK rather than CHECK for this precondition.
func (t *RepeatingTimer) ensureNonNullUserTask() {}
