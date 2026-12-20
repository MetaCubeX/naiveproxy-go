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
	"github.com/metacubex/naiveproxy-go/internal/url"
)

// Only a pending protocol request installs a completion callback. Hold a
// local reference across unlock: OnRequestComplete moves it out of r.
func (r *SessionRequest) Request(ctx context.Context, destination url.SchemeHostPort, proxyChain base.ProxyChain, key base.NetworkAnonymizationKey, requestURL url.GURL, onQueued func()) error {
	pool := r.pool
	pool.mu.Lock()
	rv := r.request(ctx, destination, proxyChain, key, requestURL)
	callback := r.callback
	pool.mu.Unlock()
	if rv != base.ERR_IO_PENDING {
		return rv
	}
	if onQueued != nil {
		onQueued()
	}
	select {
	case rv := <-callback:
		return rv
	case <-ctx.Done():
		// Resolve simultaneous cancellation and publication in pool order.
		pool.mu.Lock()
		defer pool.mu.Unlock()
		if r.callback == nil {
			return <-callback
		}
		r.reset()
		return ctx.Err()
	}
}

// The host resolver and dialer may be executing outside the pool lock.
// Stop both and join their jobs before destroying the pool's sessions.
func (s *SessionPool) cancelAndWaitForJobs() {
	s.mu.Lock()
	s.closed = true
	var jobs []*directJob
	for _, job := range s.activeJobs {
		job.cancel()
		jobs = append(jobs, job)
	}
	s.mu.Unlock()
	for _, job := range jobs {
		<-job.done
	}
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
func (j *directJob) startResolveHost(ctx context.Context) error {
	if j.key.Destination.Host == "" {
		return base.ERR_NAME_NOT_RESOLVED
	}
	dial, cancel := context.WithCancel(socket.JobValues{Context: ctx})
	j.cancel = cancel
	j.done = make(chan struct{})
	go func() {
		defer close(j.done)
		defer cancel()
		var rv error
		j.endpoint, rv = j.pool.network.Resolve(dial)
		if rv == base.ERR_IO_PENDING {
			rv = base.ERR_UNEXPECTED
		}
		j.onResolveHostComplete(dial, rv)
	}()
	return base.ERR_IO_PENDING
}
