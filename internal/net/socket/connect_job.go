// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/connect_job.cc in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"context"
	"io"
	"net"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
)

// The backup timer and nested job observe the same network sequence.
type ConnectState struct {
	loadState                base.LoadState
	hasEstablishedConnection bool
}

func (s *ConnectState) set(state base.LoadState, established bool) {
	if s != nil {
		s.loadState = state
		s.hasEstablishedConnection = established
	}
}

func (s *ConnectState) snapshot() (base.LoadState, bool) {
	return s.loadState, s.hasEstablishedConnection
}

func (s *ConnectState) EstablishingProxyTunnel() {
	s.set(base.LoadStateEstablishingProxyTunnel, true)
}

// ConnectJob drives one ConnectInternal. Context follows the
// current stage. Stopping its timer restores the caller's own deadline.
type ConnectJob[S interface {
	io.Closer
	comparable
}] struct {
	timeoutDuration time.Duration
	timer           chromium.OneShotTimer
	Delegate        func(error)
	socket          S

	Runner  *chromium.SingleThreadTaskRunner
	Context context.Context
	parent  context.Context
	cancel  context.CancelCauseFunc
}

// PassSocket moves the successful job's socket to its caller. A second
// call returns nil, as does a job that failed before SetSocket.
func (j *ConnectJob[S]) PassSocket() S {
	socket := j.socket
	var empty S
	j.socket = empty
	return socket
}

func (j *ConnectJob[S]) Connect(connectInternal func() error) error {
	if j.timeoutDuration != 0 {
		j.startTimer(j.timeoutDuration)
	}
	rv := connectInternal()
	if rv != base.ERR_IO_PENDING {
		j.stopTimerAndLogConnectCompletion(rv)
		j.Delegate = nil
	}
	return rv
}

// Clear the delegate before invoking it. The callback may destroy the job.
func (j *ConnectJob[S]) NotifyDelegateOfCompletion(rv error) {
	delegate := j.Delegate
	j.Delegate = nil
	j.stopTimerAndLogConnectCompletion(rv)
	delegate(rv)
}

// The host resolver supplies a single address and no DNS aliases.
func (j *ConnectJob[S]) SetSocket(socket S) {
	old := j.socket
	j.socket = socket
	var empty S
	if old != empty {
		if transport, ok := any(old).(net.Conn); ok {
			ssl.Disconnect(j.Runner, transport)
		} else {
			_ = old.Close()
		}
	}
}

func (j *ConnectJob[S]) ResetTimer(remainingTime time.Duration) {
	j.timer.Stop()
	j.cancelStage(nil)
	if remainingTime != 0 {
		j.startTimer(remainingTime)
	}
}

func (j *ConnectJob[S]) TimerIsRunning() bool {
	return j.timer.IsRunning()
}

// The host owns logging. Completion disarms both the timer and the
// cancellation signal seen by a pending host operation.
func (j *ConnectJob[S]) stopTimerAndLogConnectCompletion(rv error) {
	j.timer.Stop()
	j.cancelStage(rv)
}

func (j *ConnectJob[S]) onTimeout() {
	var empty S
	j.SetSocket(empty)
	j.NotifyDelegateOfCompletion(base.ERR_TIMED_OUT)
}
