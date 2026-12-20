// Go binding for base/task/single_thread_task_runner.h. Pass the
// client's default runner explicitly in place of GetCurrentDefault().

package base

import (
	"context"
	"sync"
)

// SingleThreadTaskRunner serializes callbacks on the executor's goroutine.
// No operating system thread is pinned.
type SingleThreadTaskRunner struct {
	TaskRunner
	done    chan struct{}
	workers sync.WaitGroup
}

// Call joins a task from a blocking host API. A callback on this sequence
// must call its continuation directly or use PostTask to yield.
func (r *SingleThreadTaskRunner) Call(task func()) bool {
	done := make(chan struct{})
	if !r.PostTask(func() { task(); close(done) }) {
		return false
	}
	<-done
	return true
}

// WatchCancellation adapts a Go context to an outstanding operation.
// The returned function disarms even a cancellation already posted. Both
// callback and disarm run on the sequence (Go 1.20 has no context.AfterFunc).
func (r *SingleThreadTaskRunner) WatchCancellation(ctx context.Context, callback func(error)) func() {
	if ctx.Done() == nil {
		return func() {}
	}
	stop := make(chan struct{})
	go func() {
		select {
		case <-stop:
		case <-r.done:
		case <-ctx.Done():
			r.PostTask(func() {
				select {
				case <-stop:
				default:
					callback(ctx.Err())
				}
			})
		}
	}()
	return func() { close(stop) }
}

// RunBlocking moves blocking cleanup and certificate verification off the
// sequence. Close joins these workers after the last task has returned.
func (r *SingleThreadTaskRunner) RunBlocking(f func()) {
	r.workers.Add(1)
	go func() {
		defer r.workers.Done()
		f()
	}()
}

// Stop refuses new work and discards future wake-ups. Already runnable
// tasks drain so a host Call waiting for completion cannot be stranded.
func (r *SingleThreadTaskRunner) Stop() {
	q := r.taskQueue
	q.mu.Lock()
	q.unregistered = true
	for _, pending := range q.delayedIncomingQueue {
		if h := pending.delayedTaskHandle; h != nil {
			h.valid = false
			h.heapHandle = -1
		}
	}
	q.delayedIncomingQueue = nil
	q.mu.Unlock()
	q.sequenceManager.controller.scheduleWork()
}

// Close joins the sequence from outside its own callbacks.
func (r *SingleThreadTaskRunner) Close() {
	r.Stop()
	<-r.done
	r.workers.Wait()
}
