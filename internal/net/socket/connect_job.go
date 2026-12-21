// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/connect_job.cc in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"context"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// ConnectJobImpl supplies the virtual operations of a TCP, SSL or proxy job.
type ConnectJobImpl interface {
	ConnectInternal() error
	GetLoadState() base.LoadState
	HasEstablishedConnection() bool
}

// ConnectJob drives one ConnectInternal. The stage timer restores the
// parent context when it stops. Only a top-level job owns cancelJob.
type ConnectJob struct {
	ConnectJobImpl
	priority        base.RequestPriority
	timeoutDuration time.Duration
	timer           chromium.OneShotTimer
	Delegate        func(error)
	socket          StreamSocket

	Runner    *chromium.SingleThreadTaskRunner
	Context   context.Context
	parent    context.Context
	cancel    context.CancelCauseFunc
	cancelJob context.CancelFunc
}

// Close releases the nested job and any unclaimed socket. Like ~ConnectJob,
// it also disarms the timer when the parent abandons a pending attempt.
func (j *ConnectJob) Close() {
	if owner, ok := j.ConnectJobImpl.(interface{ CloseInternal() }); ok {
		owner.CloseInternal()
	}
	if j.Delegate != nil {
		j.stopTimerAndLogConnectCompletion(base.ERR_ABORTED)
		j.Delegate = nil
	}
	j.SetSocket(nil)
	if j.cancelJob != nil {
		j.cancelJob()
		j.cancelJob = nil
	}
}

func (j *ConnectJob) Socket() StreamSocket { return j.socket }

// PassSocket moves the successful job's socket to its caller. A second
// call returns nil, as does a job that failed before SetSocket.
func (j *ConnectJob) PassSocket() StreamSocket {
	socket := j.socket
	j.socket = nil
	return socket
}

func (j *ConnectJob) Connect() error {
	if j.timeoutDuration != 0 {
		j.startTimer(j.timeoutDuration)
	}
	rv := j.ConnectInternal()
	if rv != base.ERR_IO_PENDING {
		j.stopTimerAndLogConnectCompletion(rv)
		j.Delegate = nil
	}
	return rv
}

// Clear the delegate before invoking it. The callback may destroy the job.
func (j *ConnectJob) NotifyDelegateOfCompletion(rv error) {
	delegate := j.Delegate
	j.Delegate = nil
	j.stopTimerAndLogConnectCompletion(rv)
	delegate(rv)
}

// The host resolver supplies a single address and no DNS aliases.
func (j *ConnectJob) SetSocket(socket StreamSocket) {
	old := j.socket
	j.socket = socket
	if old != nil {
		_ = old.Close()
	}
}

// Host name resolution and the priority of an HTTP CONNECT stream are fixed.
func (j *ConnectJob) changePriority(priority base.RequestPriority) {
	j.priority = priority
}

func (j *ConnectJob) ResetTimer(remainingTime time.Duration) {
	j.timer.Stop()
	j.cancelStage(nil)
	if remainingTime != 0 {
		j.startTimer(remainingTime)
	}
}

func (j *ConnectJob) TimerIsRunning() bool {
	return j.timer.IsRunning()
}

// The host owns logging. Completion disarms both the timer and the
// cancellation signal seen by a pending host operation.
func (j *ConnectJob) stopTimerAndLogConnectCompletion(rv error) {
	j.timer.Stop()
	j.cancelStage(rv)
}

func (j *ConnectJob) onTimeout() {
	j.SetSocket(nil)
	j.NotifyDelegateOfCompletion(base.ERR_TIMED_OUT)
}
