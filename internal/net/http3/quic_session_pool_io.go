// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go I/O for net/quic/quic_session_pool.cc in NaiveProxy v154.0.8037.49-5.

package http3

import (
	"context"
	"net"
	"net/netip"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
)

func (s *SessionPool) CancelRequest(r *SessionRequest) {
	r.reset()
}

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
	s.Runner.Call(func() { sessions = s.closeAllSessions(netError, quicError) })
	for _, session := range sessions {
		<-session.done
		<-session.conn.Done()
	}
}

// Host dialing may block. As with ConnectAsync, deliver even an immediate
// error on the owning sequence after CreateSessionAsync has returned.
func (s *SessionPool) connectAndConfigureSocket(ctx context.Context, callback func(net.Conn, error), addr netip.AddrPort) {
	go func() {
		udp, rv := s.configureSocket(ctx, addr)
		s.Runner.PostTask(func() { callback(udp, rv) })
	}()
}

// QuicSessionPool::ConfigureSocket. The host dialer creates and connects
// the socket, including any platform socket options. net.Conn provides no
// socket tags, DF, ECN or buffer-size controls.
func (s *SessionPool) configureSocket(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	socket, rv := s.network.Dial(ctx, "udp", addr)
	if rv == base.ERR_IO_PENDING {
		rv = base.ERR_UNEXPECTED
	}
	if rv == nil {
		rv = ctx.Err()
	}
	if rv != nil {
		if socket != nil {
			_ = socket.Close()
		}
		return nil, rv
	}
	return socket, nil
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
		endpoint, rv := j.pool.network.Resolve(dial)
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
