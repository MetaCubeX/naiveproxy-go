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
