// Go IO pump for base/message_loop/message_pump.h. Host connections
// may be other proxies, so they report completions through PostTask.

package base

import "time"

type nextWorkInfo struct {
	immediate      bool
	delayedRunTime time.Time
	recentNow      time.Time
	quit           bool
}

type messagePump struct {
	wake chan struct{}
}

func newMessagePump() *messagePump {
	return &messagePump{wake: make(chan struct{}, 1)}
}

// Coalesce notifications. The queue holds the work, including a post
// between the controller returning and the pump entering its wait.
func (p *messagePump) scheduleWork() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// Run is the host binding of the outer base::RunLoop. Call it once,
// after the client has installed its initial tasks and timers.
func (e *SingleThreadTaskExecutor) Run() {
	defer close(e.TaskRunner().done)
	c := &e.sequenceManager.controller
	c.pump.run(c)
}

func (p *messagePump) run(delegate *threadControllerWithMessagePumpImpl) {
	var timer *time.Timer
	for {
		next := delegate.doWork()
		if next.quit {
			return
		}
		if next.immediate {
			continue
		}
		if next.delayedRunTime.IsZero() {
			<-p.wake
			continue
		}
		delay := next.delayedRunTime.Sub(TimeTicksNow())
		if delay <= 0 {
			continue
		}
		// Only the pump reads this timer. Stop and drain before reusing
		// it on Go versions with buffered timer channels.
		if timer == nil {
			timer = time.NewTimer(delay)
		} else {
			timer.Reset(delay)
		}
		select {
		case <-timer.C:
		case <-p.wake:
			if !timer.Stop() {
				<-timer.C
			}
		}
	}
}
