package base

import (
	"testing"
	"time"
)

func TestWorkDeduplicator(t *testing.T) {
	var d workDeduplicator
	if d.onWorkRequested() || d.onDelayedWorkRequested() || !d.bindToCurrentThread() {
		t.Fatal("a post before binding should wake the pump when bound")
	}
	if d.onWorkRequested() || d.onDelayedWorkRequested() {
		t.Fatal("already scheduled")
	}
	d.onWorkStarted()
	if d.onWorkRequested() {
		t.Fatal("unexpected wake-up during the callback")
	}
	d.willCheckForMoreWork()
	if d.didCheckForMoreWork(false) || !d.onDelayedWorkRequested() {
		t.Fatal("a post covered by the queue check kept the pump awake")
	}
	if !d.onWorkRequested() || d.onWorkRequested() {
		t.Fatal("expected a single wake-up from idle")
	}
	d.onWorkStarted()
	d.willCheckForMoreWork()
	// The queue has been sampled, but the pump has not gone to sleep.
	if d.onWorkRequested() || !d.didCheckForMoreWork(false) {
		t.Fatal("lost a post between the queue check and the wait")
	}
	d.onWorkStarted()
	d.willCheckForMoreWork()
	if !d.didCheckForMoreWork(true) || d.onDelayedWorkRequested() {
		t.Fatal("missing immediate continuation")
	}
}

func TestThreadControllerContinuation(t *testing.T) {
	now := time.Unix(1, 0)
	r, c := newTestSequence(&now)
	r.PostTask(func() {
		r.PostTask(func() {})
		r.PostDelayedTask(func() {}, 48*time.Hour)
	})
	<-c.pump.wake
	if !c.doWork().immediate || len(c.pump.wake) != 0 {
		t.Fatal("the immediate continuation should not signal the host")
	}
	if next := c.doWork(); !next.delayedRunTime.Equal(now.Add(24*time.Hour)) || len(c.pump.wake) != 0 {
		t.Fatal("the next pump wait should be capped at one day", next)
	}
	now = now.Add(24 * time.Hour)
	if next := c.doWork(); !next.delayedRunTime.Equal(now.Add(24 * time.Hour)) {
		t.Fatal("capping a wait changed the task deadline", next)
	}
}
