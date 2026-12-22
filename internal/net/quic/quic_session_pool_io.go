// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go I/O for net/quic/quic_session_pool.cc in NaiveProxy v154.0.8037.49-5.

package quic

import (
	"context"
	"net"
	"net/netip"
	"reflect"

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
	var sockets []<-chan struct{}
	s.Runner.Call(func() {
		sockets = make([]<-chan struct{}, 0, len(s.allSessions))
		for session := range s.allSessions {
			sockets = append(sockets, session.Done())
		}
		s.closeAllSessions(netError, quicError)
	})
	for _, done := range sockets {
		<-done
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
		endpoint, rv := j.pool.clientSocketFactory.ResolveHost(dial)
		j.pool.Runner.PostTask(func() {
			j.endpoint = endpoint
			j.onResolveHostComplete(rv)
		})
	}()
	return base.ERR_IO_PENDING
}

// connectAndConfigureSocket uses the pool's host dialer both for the
// original connection and for a probe to the same resolved peer. Post
// even immediate failures to the owning sequence, as with ConnectAsync.
func (p *SessionPool) connectAndConfigureSocket(ctx context.Context, callback func(net.Conn, error), addr netip.AddrPort, current net.Conn) {
	go func() {
		udp, rv := p.configureSocket(ctx, addr, current)
		if !p.Runner.PostTask(func() { callback(udp, rv) }) && udp != nil {
			_ = udp.Close()
		}
	}()
}

// QuicSessionPool::ConfigureSocket. The host dialer creates and connects
// the socket, including any platform socket options. net.Conn provides no
// socket tags, DF, ECN or buffer-size controls.
func (p *SessionPool) configureSocket(ctx context.Context, addr netip.AddrPort, current net.Conn) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	socket, rv := p.clientSocketFactory.DialEndpoint(ctx, "udp", addr)
	// The dialer must return a fresh socket. Never close the active path
	// if it is inadvertently returned for a port migration probe.
	if current != nil && socket != nil && reflect.ValueOf(socket).Comparable() && socket == current {
		return nil, base.ERR_UNEXPECTED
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
