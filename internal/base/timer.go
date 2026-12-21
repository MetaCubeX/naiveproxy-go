// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/timer/timer.cc in NaiveProxy v154.0.8037.49-5.

package base

import "time"

// A timer belongs to one sequence. Start takes the current task runner
// explicitly because the Go host has no thread-local default. As in TimerBase,
// the bound callback is reused. Do not copy a timer after its first Start.
type delayTimerBase struct {
	taskRunner        *SingleThreadTaskRunner
	delayedTaskHandle *DelayedTaskHandle
	delay             time.Duration
	timerCallback     func()
	userTask          func()
}

func (t *delayTimerBase) IsRunning() bool { return t.delayedTaskHandle.IsValid() }

func (t *delayTimerBase) abandonScheduledTask() {
	t.delayedTaskHandle.CancelTask()
	t.delayedTaskHandle = nil
}

func (t *delayTimerBase) GetCurrentDelay() time.Duration { return t.delay }

func (t *delayTimerBase) startInternal(runner *SingleThreadTaskRunner, delay time.Duration) {
	t.taskRunner = runner
	t.delay = Nanoseconds(int64(delay))
	t.abandonScheduledTask()
	t.scheduleNewTask(t.delay)
}

func (t *delayTimerBase) scheduleNewTask(delay time.Duration) {
	if delay < 0 {
		delay = 0
	}
	t.delayedTaskHandle = t.taskRunner.PostCancelableDelayedTask(t.timerCallback, delay)
}

type OneShotTimer struct{ delayTimerBase }

func (t *OneShotTimer) Start(runner *SingleThreadTaskRunner, delay time.Duration, userTask func()) {
	Check(userTask != nil, "OneShotTimer: missing callback")
	t.userTask = userTask
	if t.timerCallback == nil {
		t.timerCallback = t.runUserTask
	}
	t.startInternal(runner, delay)
}

func (t *OneShotTimer) Stop() {
	t.abandonScheduledTask()
	t.userTask = nil
}

func (t *OneShotTimer) runUserTask() {
	task := t.userTask
	t.Stop()
	task()
}

type RepeatingTimer struct{ delayTimerBase }

func (t *RepeatingTimer) Start(runner *SingleThreadTaskRunner, delay time.Duration, userTask func()) {
	t.userTask = userTask
	if t.timerCallback == nil {
		t.timerCallback = t.runUserTask
	}
	t.startInternal(runner, delay)
}

func (t *RepeatingTimer) Stop() { t.abandonScheduledTask() }

func (t *RepeatingTimer) runUserTask() {
	task := t.userTask
	t.scheduleNewTask(t.GetCurrentDelay())
	task()
}
