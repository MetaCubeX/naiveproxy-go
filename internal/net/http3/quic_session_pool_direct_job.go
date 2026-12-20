// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_session_pool_direct_job.cc in NaiveProxy v154.0.8037.49-5.

package http3

import (
	"context"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/quic"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
)

type directJobState uint8

const (
	directNone directJobState = iota
	directResolveHost
	directResolveHostComplete
	directAttemptSession
)

// Each direct job covers resolution and one session attempt.
type directJob struct {
	quicJob

	callback       func(*SessionPool, *directJob, error)
	ioState        directJobState
	endpoint       socket.ServiceEndpoint
	sessionAttempt *sessionAttempt
}

func newDirectJob(pool *SessionPool, key quic.SessionAliasKey, handle cryptoClientConfigHandle) *directJob {
	return &directJob{quicJob: newQuicJob(pool, key, handle), ioState: directResolveHost}
}

// The pool lock protects callback registration and request attachment.
func (j *directJob) run(ctx context.Context, callback func(*SessionPool, *directJob, error)) error {
	rv := j.doLoop(ctx, nil)
	if rv == base.ERR_IO_PENDING {
		j.callback = callback
	}
	return rv
}

func (j *directJob) doLoop(ctx context.Context, rv error) error {
	for {
		state := j.ioState
		j.ioState = directNone
		switch state {
		case directResolveHost:
			rv = j.doResolveHost(ctx)
		case directResolveHostComplete:
			rv = j.doResolveHostComplete(rv)
		case directAttemptSession:
			rv = j.doAttemptSession(ctx)
		default:
			panic("invalid QUIC direct job state")
		}
		// A pending resolver owns ioState as soon as it starts.
		if rv == base.ERR_IO_PENDING || j.ioState == directNone {
			return rv
		}
	}
}

func (j *directJob) doResolveHost(ctx context.Context) error {
	j.ioState = directResolveHostComplete
	return j.startResolveHost(ctx)
}

func (j *directJob) doResolveHostComplete(rv error) error {
	if rv != nil {
		return rv
	}
	if j.pool.hasActiveSession(j.key.SessionKey) {
		return nil
	}
	// No other origin is eligible for IP pooling with this proxy.
	j.ioState = directAttemptSession
	return nil
}

func (j *directJob) doAttemptSession(ctx context.Context) error {
	// The only candidate is the resolved proxy with a known QUIC version.
	if !j.endpoint.IsValid() {
		return base.ERR_DNS_NO_MATCHING_SUPPORTED_ALPN
	}
	j.sessionAttempt = newSessionAttempt(j, j.endpoint)
	return j.sessionAttempt.start(ctx, j.onJobComplete)
}

func (j *directJob) onResolveHostComplete(ctx context.Context, rv error) {
	j.ioState = directResolveHostComplete
	if rv = j.doLoop(ctx, rv); rv != base.ERR_IO_PENDING {
		j.onJobComplete(rv)
	}
}

func (j *directJob) onJobComplete(rv error) {
	defer close(j.done)
	defer j.cancel()
	if j.callback != nil {
		callback := j.callback
		j.callback = nil
		callback(j.pool, j, rv)
	}
}
