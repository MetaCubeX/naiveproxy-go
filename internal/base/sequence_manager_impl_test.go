package base

import (
	"testing"
	"time"
)

// Drive the same controller one turn at a time, without a host wait.
func newTestSequence(now *time.Time) (*SingleThreadTaskRunner, *threadControllerWithMessagePumpImpl) {
	e := NewSingleThreadTaskExecutor()
	e.sequenceManager.nowTicks = func() time.Time { return *now }
	return e.TaskRunner(), &e.sequenceManager.controller
}

func TestSequenceManagerDelayedTaskGroup(t *testing.T) {
	now := time.Unix(1, 0)
	r, c := newTestSequence(&now)
	var order string
	r.PostDelayedTask(func() { order += "d" }, 3*time.Microsecond)
	r.PostDelayedTask(func() { order += "b" }, 2*time.Microsecond)
	r.PostDelayedTask(func() { order += "c" }, 2*time.Microsecond)
	now = now.Add(time.Microsecond)
	next := c.doWork()
	if next.immediate || !next.delayedRunTime.Equal(now.Add(time.Microsecond)) || order != "" {
		t.Fatal(next, order)
	}
	now = now.Add(2 * time.Microsecond)
	// An immediate task posted before selection precedes the entire
	// overdue group. Its continuation is posted after promotion.
	r.PostDelayedTask(func() {
		order += "a"
		r.PostTask(func() { order += "e" })
	}, 0)
	for c.doWork().immediate {
	}
	if order != "abcde" {
		t.Fatal(order)
	}
}

func TestTaskQueueSelectorImmediateStarvation(t *testing.T) {
	now := time.Unix(1, 0)
	r, c := newTestSequence(&now)
	var order string
	for _, ch := range "01234567" {
		ch := ch
		r.PostDelayedTask(func() {
			order += string(ch)
			if ch == '0' {
				r.PostTask(func() { order += "a" })
				r.PostTask(func() { order += "b" })
			}
		}, time.Second)
	}
	now = now.Add(time.Second)
	for c.doWork().immediate {
	}
	if order != "0123a456b7" {
		t.Fatal(order)
	}
}

func TestTaskOrderSequenceNumberRollover(t *testing.T) {
	before := taskOrder{sequenceNum: 1<<31 - 1}
	after := taskOrder{sequenceNum: -1 << 31}
	if !before.less(after) || after.less(before) {
		t.Fatal("TaskOrder must compare the signed difference")
	}
	// DelayedIncomingQueue::Compare compares the two signed numbers directly.
	queue := delayedIncomingQueue{{taskOrder: before}, {taskOrder: after}}
	if queue.Less(0, 1) || !queue.Less(1, 0) {
		t.Fatal("unexpected delayed heap order")
	}
}

func TestEmptyDelayedTaskHandle(t *testing.T) {
	var handle DelayedTaskHandle
	if handle.IsValid() {
		t.Fatal("a default-constructed handle has no delegate")
	}
	handle.CancelTask()
}

func TestDelayedWakeUpUsesFreshTimeAfterCallback(t *testing.T) {
	var now time.Time
	r, c := newTestSequence(&now)
	reads := 0
	c.taskSource.nowTicks = func() time.Time { reads++; return now }
	r.PostDelayedTask(func() { now = now.Add(time.Second) }, time.Second)
	r.PostDelayedTask(func() {}, 2*time.Second)
	if reads != 2 {
		t.Fatal("a post must reuse its clock sample when scheduling", reads)
	}
	now = now.Add(time.Second)
	reads = 0
	if next := c.doWork(); !next.immediate || reads != 2 {
		t.Fatal("expected one sample for selection and another after the task", next, reads)
	}
	if next := c.doWork(); next.immediate || !next.delayedRunTime.IsZero() {
		t.Fatal("the second timer should already have run", next)
	}
}

func TestOverdueWakeUpAfterCancel(t *testing.T) {
	now := time.Unix(1, 0)
	r, c := newTestSequence(&now)
	first := r.PostCancelableDelayedTask(func() { t.Fatal("canceled task ran") }, time.Second)
	var fired bool
	r.PostDelayedTask(func() { fired = true }, 2*time.Second)
	<-c.pump.wake
	now = now.Add(2 * time.Second)
	first.CancelTask()
	if c.workDeduplicator.state.Load() != doWorkPending || len(c.pump.wake) != 1 {
		t.Fatal("the next deadline is due and must schedule immediate work")
	}
	<-c.pump.wake
	r.PostTask(func() {})
	if len(c.pump.wake) != 0 {
		t.Fatal("immediate post woke a pump already scheduled for overdue work")
	}
	if !c.doWork().immediate || fired {
		t.Fatal("a new immediate task must precede the overdue group")
	}
	if next := c.doWork(); !fired || next.immediate || !next.delayedRunTime.IsZero() {
		t.Fatal("overdue work did not run exactly once", next)
	}
}

func TestCancelFrontWithSameWakeUp(t *testing.T) {
	now := time.Unix(1, 0)
	r, c := newTestSequence(&now)
	first := r.PostCancelableDelayedTask(func() { t.Fatal("canceled task ran") }, time.Second)
	var fired bool
	second := r.PostCancelableDelayedTask(func() { fired = true }, time.Second)
	select {
	case <-c.pump.wake:
	default:
		t.Fatal("first deadline did not wake the pump")
	}
	first.CancelTask()
	select {
	case <-c.pump.wake:
		t.Fatal("cancellation woke the pump without moving the deadline")
	default:
	}
	if next := c.doWork(); !next.delayedRunTime.Equal(now.Add(time.Second)) {
		t.Fatal(next)
	}
	now = now.Add(time.Second)
	if next := c.doWork(); next.immediate || !next.delayedRunTime.IsZero() || !fired || second.IsValid() {
		t.Fatal("replacement timer was lost or left a stale wake-up", next)
	}
}

func TestCancelDelayedTask(t *testing.T) {
	now := time.Unix(1, 0)
	r, c := newTestSequence(&now)
	unexpected := func() { t.Fatal("canceled task ran") }
	last := r.PostCancelableDelayedTask(unexpected, 4*time.Second)
	first := r.PostCancelableDelayedTask(unexpected, time.Second)
	var ready *DelayedTaskHandle
	var ran bool
	ready = r.PostCancelableDelayedTask(func() {
		if ready.IsValid() {
			t.Fatal("running task retained its handle")
		}
		ran = true
	}, 2*time.Second)
	other := r.PostCancelableDelayedTask(unexpected, 2*time.Second)
	last.CancelTask()
	first.CancelTask()
	first.CancelTask()
	next := c.doWork()
	if !next.delayedRunTime.Equal(now.Add(2*time.Second)) || first.IsValid() || last.IsValid() {
		t.Fatal(next)
	}
	now = next.delayedRunTime
	if !c.doWork().immediate || !ran || !other.IsValid() {
		t.Fatal("second task should still be queued")
	}
	other.CancelTask()
	r.PostTask(func() { ran = false })
	if !c.doWork().immediate || !ran {
		t.Fatal("a promoted task with an invalidated handle keeps its turn")
	}
	if next = c.doWork(); ran || next.immediate || !next.delayedRunTime.IsZero() {
		t.Fatal(next)
	}
}
