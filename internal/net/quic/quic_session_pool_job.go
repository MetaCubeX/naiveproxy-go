// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_session_pool_job.cc in NaiveProxy v154.0.8037.49-5.

package quic

import (
	"context"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
)

type quicJob struct {
	pool               *SessionPool
	key                core.SessionAliasKey
	cryptoConfigHandle cryptoClientConfigHandle
	requests           map[*SessionRequest]struct{}

	done   chan struct{}
	cancel context.CancelFunc
}

func newQuicJob(pool *SessionPool, key core.SessionAliasKey, cryptoConfigHandle cryptoClientConfigHandle) quicJob {
	return quicJob{
		pool:               pool,
		key:                key,
		cryptoConfigHandle: cryptoConfigHandle,
		requests:           make(map[*SessionRequest]struct{}),
	}
}

func (j *quicJob) addRequest(request *SessionRequest) {
	request.addedToJob()
	j.requests[request] = struct{}{}
	// A proxy tunnel only waits for the final session completion.
}

func (j *quicJob) removeRequest(request *SessionRequest) {
	request.removedFromJob()
	_, ok := j.requests[request]
	base.Check(ok, "unknown QUIC session request")
	delete(j.requests, request)
}
