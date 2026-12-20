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
	cancel      context.CancelFunc
	priority    spdy.Priority
	connectFunc ConnectFunc
	state       ConnectState
	delegate    *group
}

// The host resolver and dialer have no task priority parameter.
func (job *poolConnectJob) changePriority(priority spdy.Priority) {
	job.priority = priority
}

// Start the job after RequestSocketInternal has registered it. Even a
// synchronous result from an existing session must observe the new request.
func (job *poolConnectJob) connect() {
	p := job.delegate.clientSocketPool
	job.Context, job.cancel = context.WithCancel(job.Context)
	job.state.set(base.LoadStateResolvingHost, false)
	p.jobs.Add(1)
	p.runner.PostTask(func() {
		job.connectFunc(job.Context, &job.state, func(socket StreamSocket, rv error) {
			p.onJobComplete(job, socket, rv)
		})
	})
}

func (p *Pool) onJobComplete(job *poolConnectJob, socket StreamSocket, rv error) {
	defer p.jobs.Done()
	defer job.cancel()
	job.SetSocket(socket)
	if job.delegate != nil {
		job.notifyDelegateOfCompletion(rv)
	}
	if job.socket != nil {
		p.toClose = append(p.toClose, job.PassSocket())
	}
	p.closeRetiredSockets()
}

// As in ConnectJob::NotifyDelegateOfCompletion, the delegate takes
// ownership of this job. A prior cancellation clears the delegate.
func (job *poolConnectJob) notifyDelegateOfCompletion(rv error) {
	delegate := job.delegate
	job.delegate = nil
	delegate.onConnectJobComplete(rv, job)
}

// A socket destructor may reenter the pool. Finish mutating the group first.
func (p *Pool) closeRetiredSockets() {
	toClose := p.toClose
	p.toClose = nil
	for _, socket := range toClose {
		_ = socket.Close()
	}
}

// Commit and deliver in posting order. The callback may immediately
// reuse its handle or start another request on the same sequence.
func (p *Pool) postUserCallback(pending *callbackResultPair) {
	p.runner.PostTask(func() { p.runPostedUserCallback(pending) })
}

func (p *Pool) runPostedUserCallback(pending *callbackResultPair) {
	callback := p.invokeUserCallback(pending)
	if callback != nil {
		callback(pending.result)
	}
}

// The proxy shuts down its handles before it destroys the pool. An
// outstanding backup job may still be using a transport at that point.
func (p *Pool) Close() {
	p.runner.Call(p.shutdown)
	p.jobs.Wait()
}

func (p *Pool) shutdown() {
	p.closed = true
	p.flushWithError(net.ErrClosed)
	p.groupMap = nil
	p.closeRetiredSockets()
}
