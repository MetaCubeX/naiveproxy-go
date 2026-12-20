// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/connect_job.cc in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"context"
	"io"
	"sync"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// The pool's backup timer observes the nested job's GetLoadState and
// HasEstablishedConnection while the network goroutine is blocked in I/O.
type ConnectState struct {
	mu                       sync.Mutex
	loadState                base.LoadState
	hasEstablishedConnection bool
}

func (s *ConnectState) set(state base.LoadState, established bool) {
	if s != nil {
		s.mu.Lock()
		s.loadState = state
		s.hasEstablishedConnection = established
		s.mu.Unlock()
	}
}

func (s *ConnectState) snapshot() (base.LoadState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadState, s.hasEstablishedConnection
}

func (s *ConnectState) EstablishingProxyTunnel() {
	s.set(base.LoadStateEstablishingProxyTunnel, true)
}

// ConnectJob drives one blocking ConnectInternal. Context follows the
// current stage. Stopping its timer restores the caller's own deadline.
type ConnectJob[S interface {
	io.Closer
	comparable
}] struct {
	timeoutDuration time.Duration
	socket          S

	Context context.Context
	parent  context.Context
	cancel  context.CancelFunc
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
		j.ResetTimer(j.timeoutDuration)
	}
	rv := connectInternal()
	// The socket wrappers wait for pending I/O and transfer ownership before
	// returning. OnTimeout takes precedence if the job's own timer fired.
	if j.cancel != nil && j.Context.Err() == context.DeadlineExceeded && j.parent.Err() == nil {
		rv = j.onTimeout()
	}
	j.stopTimer()
	return rv
}

// The host resolver supplies a single address and no DNS aliases.
func (j *ConnectJob[S]) SetSocket(socket S) {
	old := j.socket
	j.socket = socket
	var empty S
	if old != empty {
		_ = old.Close()
	}
}

func (j *ConnectJob[S]) ResetTimer(remainingTime time.Duration) {
	j.stopTimer()
	if remainingTime != 0 {
		j.parent = j.Context
		j.Context, j.cancel = context.WithTimeout(j.parent, remainingTime)
	}
}

func (j *ConnectJob[S]) stopTimer() {
	if j.cancel != nil {
		j.cancel()
		j.Context, j.parent, j.cancel = j.parent, nil, nil
	}
}

func (j *ConnectJob[S]) onTimeout() error {
	var empty S
	j.SetSocket(empty)
	return base.ERR_TIMED_OUT
}
