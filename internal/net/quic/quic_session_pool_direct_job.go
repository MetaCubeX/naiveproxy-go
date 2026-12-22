// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_session_pool_direct_job.cc in NaiveProxy v154.0.8037.49-5.

package quic

import (
	"context"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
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
	certVerifyFlags uint32

	ctx            context.Context
	callback       func(error)
	ioState        directJobState
	endpoint       socket.ServiceEndpoint
	sessionAttempt *sessionAttempt
}

func newDirectJob(pool *SessionPool, key SessionAliasKey, handle cryptoClientConfigHandle, certVerifyFlags uint32) *directJob {
	return &directJob{
		quicJob:         newQuicJob(pool, key, handle),
		certVerifyFlags: certVerifyFlags,
		ioState:         directResolveHost,
	}
}

func (j *directJob) run(ctx context.Context, callback func(error)) error {
	j.ctx = ctx
	rv := j.doLoop(nil)
	if rv == base.ERR_IO_PENDING {
		j.callback = callback
	}
	return rv
}

func (j *directJob) doLoop(rv error) error {
	for {
		state := j.ioState
		j.ioState = directNone
		switch state {
		case directResolveHost:
			chromium.Check(rv == nil, "unexpected error before QUIC host resolution")
			rv = j.doResolveHost()
		case directResolveHostComplete:
			rv = j.doResolveHostComplete(rv)
		case directAttemptSession:
			rv = j.doAttemptSession()
		default:
			panic("invalid QUIC direct job state")
		}
		if j.ioState == directNone || rv == base.ERR_IO_PENDING {
			return rv
		}
	}
}

func (j *directJob) doResolveHost() error {
	j.ioState = directResolveHostComplete
	return j.startResolveHost()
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

func (j *directJob) doAttemptSession() error {
	// The only candidate is the resolved proxy with a known QUIC version.
	if !j.endpoint.IsValid() {
		return base.ERR_DNS_NO_MATCHING_SUPPORTED_ALPN
	}
	j.sessionAttempt = newSessionAttempt(j, j.endpoint, j.certVerifyFlags)
	return j.sessionAttempt.start(j.ctx, j.onSessionAttemptComplete)
}

func (j *directJob) onResolveHostComplete(rv error) {
	j.ioState = directResolveHostComplete
	rv = j.doLoop(rv)

	if rv != base.ERR_IO_PENDING && j.callback != nil {
		callback := j.callback
		j.callback = nil
		callback(rv)
	}
}

func (j *directJob) onSessionAttemptComplete(rv error) {
	chromium.Check(rv != base.ERR_IO_PENDING, "QUIC session attempt completed with pending I/O")
	if j.callback != nil {
		callback := j.callback
		j.callback = nil
		callback(rv)
	}
}
