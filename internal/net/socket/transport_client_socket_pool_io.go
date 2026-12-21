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
	cancelJob   context.CancelFunc
	priority    spdy.Priority
	connectFunc ConnectFunc
	state       ConnectState
	pool        *Pool
}

// The host resolver and dialer have no task priority parameter.
func (job *poolConnectJob) changePriority(priority spdy.Priority) {
	job.priority = priority
}

// Pending jobs outlive the initiating request. Connect and its callback
// run on the same sequence, so registration precedes any completion.
func (job *poolConnectJob) connectInternal() error {
	p := job.pool
	job.Context, job.cancelJob = context.WithCancel(job.Context)
	job.state.set(base.LoadStateResolvingHost, false)
	socket, rv := job.connectFunc(job.Context, &job.state, func(socket StreamSocket, rv error) {
		p.onJobComplete(job, socket, rv)
	})
	if rv == base.ERR_IO_PENDING {
		p.jobs.Add(1)
	} else {
		job.SetSocket(socket)
		job.cancelJob()
	}
	return rv
}

func (p *Pool) onJobComplete(job *poolConnectJob, socket StreamSocket, rv error) {
	defer p.jobs.Done()
	defer job.cancelJob()
	job.SetSocket(socket)
	if job.Delegate != nil {
		job.NotifyDelegateOfCompletion(rv)
	}
	if job.socket != nil {
		p.toClose = append(p.toClose, job.PassSocket())
	}
	p.closeRetiredSockets()
}

// A socket destructor may reenter the pool. Finish mutating the group first.
func (p *Pool) closeRetiredSockets() {
	toClose := p.toClose
	p.toClose = nil
	for _, socket := range toClose {
		_ = socket.Close()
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
