// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/client_socket_pool_manager_impl.cc in NaiveProxy v154.0.8037.49-5.

package socket

import (
	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// PoolManager serves the normal socket pool of one immutable proxy chain.
// NetworkAnonymizationKey is part of a socket group, not a separate pool.
type PoolManager struct {
	PoolLimits
	runner *chromium.SingleThreadTaskRunner

	pool   *Pool
	closed bool
}

func NewPoolManager(runner *chromium.SingleThreadTaskRunner, limits PoolLimits) *PoolManager {
	if limits == (PoolLimits{}) {
		limits = PoolLimits{
			SocketSoftCapPerPool:    socketSoftCapPerPool,
			MaxSocketsPerProxyChain: maxSocketsPerProxyChain,
			MaxSocketsPerGroup:      maxSocketsPerGroup,
			UsedIdleSocketTimeout:   usedIdleSocketTimeout,
		}
	}
	return &PoolManager{runner: runner, PoolLimits: limits}
}

// Tear down the pool on its owning sequence, then wait for outstanding
// jobs from the caller of NetworkSession.Close.
func (m *PoolManager) Close() {
	var pool *Pool
	m.runner.Call(func() {
		m.closed = true
		pool = m.pool
		if pool != nil {
			pool.shutdown()
		}
	})
	if pool != nil {
		pool.jobs.Wait()
	}
}

func (m *PoolManager) CloseIdleSockets() {
	if m.pool != nil {
		m.pool.CloseIdleSockets()
	}
}

func (m *PoolManager) GetSocketPool(proxyChain base.ProxyChain) *Pool {
	if m.closed {
		return nil
	}
	if m.pool != nil {
		return m.pool
	}

	var socketsPerProxyChain, socketsPerGroup int
	if proxyChain.IsDirect() {
		socketsPerProxyChain = m.SocketSoftCapPerPool
		socketsPerGroup = m.MaxSocketsPerGroup
	} else {
		socketsPerProxyChain = m.MaxSocketsPerProxyChain
		socketsPerGroup = m.MaxSocketsPerGroup
		if socketsPerProxyChain < socketsPerGroup {
			socketsPerGroup = socketsPerProxyChain
		}
	}
	m.pool = newPool(m.runner, socketsPerProxyChain, socketsPerGroup, m.UsedIdleSocketTimeout)
	return m.pool
}
