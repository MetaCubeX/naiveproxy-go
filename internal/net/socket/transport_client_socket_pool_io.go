// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/transport_client_socket_pool.cc in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"context"
	"net"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
)

// Keep the host dialer's values, but give a shared job its own deadline
// and cancellation (Go 1.20). Its first caller may already have received
// another job's result when this connection finally completes.
type JobValues struct{ context.Context }

func (JobValues) Deadline() (time.Time, bool) { return time.Time{}, false }
func (JobValues) Done() <-chan struct{}       { return nil }
func (JobValues) Err() error                  { return nil }

type poolConnectJob struct {
	ConnectJob[StreamSocket]
	priority    spdy.Priority
	connectFunc ConnectFunc
	state       ConnectState
	delegate    *group
}

// The host resolver and dialer have no task priority parameter.
func (job *poolConnectJob) changePriority(priority spdy.Priority) {
	job.priority = priority
}

// Host jobs complete asynchronously. The pool lock keeps their callbacks
// from running before RequestSocketInternal has finished registering them.
func (job *poolConnectJob) connect() {
	p := job.delegate.clientSocketPool
	job.Context, job.cancel = context.WithCancel(job.Context)
	job.state.set(base.LoadStateResolvingHost, false)
	p.jobs.Add(1)
	go func() {
		defer p.jobs.Done()
		defer job.cancel()
		socket, rv := job.connectFunc(job.Context, &job.state)
		p.mu.Lock()
		job.SetSocket(socket)
		if job.delegate != nil {
			job.notifyDelegateOfCompletion(rv)
		}
		// A canceled or unclaimed failed job still owns its socket.
		if job.socket != nil {
			p.toClose = append(p.toClose, job.PassSocket())
		}
		p.unlock()
	}()
}

// As in ConnectJob::NotifyDelegateOfCompletion, the delegate takes
// ownership of this job. A prior cancellation clears it under the pool lock.
func (job *poolConnectJob) notifyDelegateOfCompletion(rv error) {
	delegate := job.delegate
	job.delegate = nil
	delegate.onConnectJobComplete(rv, job)
}

// A transport destructor can re-enter the pool. Close after unlocking.
func (p *Pool) unlock() {
	toClose := p.toClose
	p.toClose = nil
	p.mu.Unlock()
	for _, socket := range toClose {
		_ = socket.Close()
	}
}

// Queue the task under p.mu. Start only the head so handles
// are committed in posting order, including during a flush.
func (p *Pool) postUserCallback(pending *callbackResultPair) {
	if p.lastPostedCallback == nil {
		go p.runPostedUserCallback(pending)
	} else {
		p.lastPostedCallback.next = pending
	}
	p.lastPostedCallback = pending
}

func (p *Pool) runPostedUserCallback(pending *callbackResultPair) {
	p.mu.Lock()
	callback := p.invokeUserCallback(pending)
	if pending.next != nil {
		go p.runPostedUserCallback(pending.next)
		pending.next = nil
	} else if p.lastPostedCallback == pending {
		p.lastPostedCallback = nil
	}
	p.mu.Unlock()

	// The handle is committed. User code may reuse it immediately,
	// block on a preamble or wait for a later completion in this queue.
	if callback != nil {
		callback(pending.result)
	}
}

// The proxy shuts down its handles before it destroys the pool. An
// outstanding backup job may still be using a transport at that point.
func (p *Pool) Close() {
	p.mu.Lock()
	p.closed = true
	p.flushWithError(net.ErrClosed)
	p.groupMap = nil
	p.unlock()
	p.jobs.Wait()
}
