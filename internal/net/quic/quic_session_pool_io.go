// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go I/O for net/quic/quic_session_pool.cc in NaiveProxy v154.0.8037.49-5.

package quic

import (
	"context"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
)

// The host resolver and dialer run outside the network sequence.
// Stop both and join their jobs before destroying the pool's sessions.
func (s *SessionPool) cancelAndWaitForJobs() {
	var jobs []*directJob
	s.Runner.Call(func() {
		s.closed = true
		for _, job := range s.activeJobs {
			job.cancel()
			jobs = append(jobs, job)
		}
	})
	for _, job := range jobs {
		<-job.done
	}
}

// Request shutdown for all sessions on the network sequence before
// waiting on any host socket. Neither wait may run on that sequence.
func (s *SessionPool) closeAllSessionsAndWait(netError error, quicError uint32) {
	var sessions []*Session
	s.Runner.Call(func() {
		sessions = make([]*Session, 0, len(s.allSessions))
		for _, session := range s.allSessions {
			sessions = append(sessions, session)
		}
		s.closeAllSessions(netError, quicError)
	})
	for _, session := range sessions {
		<-session.done
		<-session.SpdySession.Done()
	}
}

// The job, not its first waiter, owns the resolver and dialer context.
// Both host operations return a final result and never schedule callbacks.
func (j *directJob) startResolveHost() error {
	if j.key.Destination.Host == "" {
		return base.ERR_NAME_NOT_RESOLVED
	}
	dial, cancel := context.WithCancel(socket.JobValues{Context: j.ctx})
	j.ctx, j.cancel = dial, cancel
	j.done = make(chan struct{})
	go func() {
		endpoint, rv := j.pool.hostResolver(dial)
		if rv == base.ERR_IO_PENDING {
			rv = base.ERR_UNEXPECTED
		}
		j.pool.Runner.PostTask(func() {
			j.endpoint = endpoint
			j.onResolveHostComplete(rv)
		})
	}()
	return base.ERR_IO_PENDING
}
