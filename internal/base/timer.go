// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/timer/timer.cc in NaiveProxy v154.0.8037.49-5.

package base

import "time"

// A timer belongs to one sequence. Start takes the current task runner
// explicitly because the Go host has no thread-local default.
type delayTimerBase struct {
	taskRunner        *SingleThreadTaskRunner
	delayedTaskHandle *DelayedTaskHandle
	delay             time.Duration
	userTask          func()
}

func (t *delayTimerBase) IsRunning() bool { return t.delayedTaskHandle.IsValid() }

func (t *delayTimerBase) abandonScheduledTask() {
	t.delayedTaskHandle.CancelTask()
	t.delayedTaskHandle = nil
}

func (t *delayTimerBase) GetCurrentDelay() time.Duration { return t.delay }

func (t *delayTimerBase) startInternal(runner *SingleThreadTaskRunner, delay time.Duration, callback func()) {
	t.taskRunner = runner
	t.delay = delay
	t.abandonScheduledTask()
	t.scheduleNewTask(delay, callback)
}

func (t *delayTimerBase) scheduleNewTask(delay time.Duration, callback func()) {
	if delay < 0 {
		delay = 0
	}
	t.delayedTaskHandle = t.taskRunner.PostCancelableDelayedTask(callback, delay)
}

type OneShotTimer struct{ delayTimerBase }

func (t *OneShotTimer) Start(runner *SingleThreadTaskRunner, delay time.Duration, userTask func()) {
	t.userTask = userTask
	t.startInternal(runner, delay, t.runUserTask)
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
	t.startInternal(runner, delay, t.runUserTask)
}

func (t *RepeatingTimer) Stop() { t.abandonScheduledTask() }

func (t *RepeatingTimer) runUserTask() {
	task := t.userTask
	t.scheduleNewTask(t.delay, t.runUserTask)
	task()
}
