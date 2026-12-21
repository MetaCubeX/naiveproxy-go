package base

import (
	"testing"
	"time"
)

func TestOneShotTimerRestart(t *testing.T) {
	now := time.Unix(1, 0)
	r, c := newTestSequence(&now)
	var timer OneShotTimer
	timer.Start(r, time.Second, func() { t.Fatal("replaced task ran") })
	called := false
	timer.Start(r, -time.Second, func() {
		if timer.IsRunning() {
			t.Fatal("timer still running inside callback")
		}
		timer.Start(r, 2*time.Second, func() { called = true })
	})
	next := c.doWork()
	if !timer.IsRunning() || !next.delayedRunTime.Equal(now.Add(2*time.Second)) || called {
		t.Fatal(next)
	}
	now = next.delayedRunTime
	c.doWork()
	if !called || timer.IsRunning() {
		t.Fatal("one-shot timer did not fire and stop")
	}
}

func TestOneShotTimerRestartAfterPromotion(t *testing.T) {
	now := time.Unix(1, 0)
	r, c := newTestSequence(&now)
	var timer OneShotTimer
	called := false
	timer.Start(r, time.Second, func() { t.Fatal("replaced task ran") })
	// The immediate task runs after promotion but before the old timer.
	r.PostTask(func() {
		timer.Start(r, 2500*time.Nanosecond, func() { called = true })
	})
	now = now.Add(time.Second)
	if !c.doWork().immediate || timer.GetCurrentDelay() != 2*time.Microsecond {
		t.Fatal("timer was not restarted with the new TimeDelta")
	}
	next := c.doWork()
	if called || !timer.IsRunning() || !next.delayedRunTime.Equal(now.Add(2*time.Microsecond)) {
		t.Fatal("the old task consumed the new timer callback", next)
	}
	now = next.delayedRunTime
	c.doWork()
	if !called || timer.IsRunning() {
		t.Fatal("restarted one-shot timer did not fire and stop")
	}
}

func TestOneShotTimerRejectsEmptyTask(t *testing.T) {
	now := time.Unix(1, 0)
	r, _ := newTestSequence(&now)
	var timer OneShotTimer
	defer func() {
		if recover() == nil || timer.IsRunning() {
			t.Fatal("OneShotTimer must check the callback before posting")
		}
	}()
	timer.Start(r, time.Second, nil)
}

func TestRepeatingTimerSchedulesBeforeUserTask(t *testing.T) {
	now := time.Unix(1, 0)
	r, c := newTestSequence(&now)
	var timer RepeatingTimer
	calls := 0
	timer.Start(r, time.Second, func() {
		if !timer.IsRunning() {
			t.Fatal("missing next task inside callback")
		}
		calls++
		now = now.Add(time.Millisecond)
		if calls == 2 {
			timer.Stop()
		}
	})
	now = now.Add(3 * time.Second)
	expected := now.Add(time.Second)
	if next := c.doWork(); !next.delayedRunTime.Equal(expected) {
		t.Fatal(next)
	}
	now = expected
	if next := c.doWork(); next.immediate || !next.delayedRunTime.IsZero() || timer.IsRunning() || calls != 2 {
		t.Fatal(next, calls)
	}
}
