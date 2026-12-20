// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/client_socket_pool_manager_impl.cc in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"sync"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// PoolManager serves the normal socket pool of one immutable proxy chain.
// NetworkAnonymizationKey is part of a socket group, not a separate pool.
type PoolManager struct {
	PoolLimits

	mu     sync.Mutex
	pool   *Pool
	closed bool
}

func NewPoolManager(limits PoolLimits) *PoolManager {
	if limits == (PoolLimits{}) {
		limits = PoolLimits{
			SocketSoftCapPerPool:    socketSoftCapPerPool,
			MaxSocketsPerProxyChain: maxSocketsPerProxyChain,
			MaxSocketsPerGroup:      maxSocketsPerGroup,
			UsedIdleSocketTimeout:   usedIdleSocketTimeout,
		}
	}
	return &PoolManager{PoolLimits: limits}
}

// Closing sockets can run callbacks. Drop the manager lock before
// canceling the outstanding jobs or closing an idle socket.
func (m *PoolManager) Close() {
	m.mu.Lock()
	m.closed = true
	pool := m.pool
	m.mu.Unlock()
	if pool != nil {
		pool.Close()
	}
}

func (m *PoolManager) CloseIdleSockets() {
	m.mu.Lock()
	pool := m.pool
	m.mu.Unlock()
	if pool != nil {
		pool.CloseIdleSockets()
	}
}

func (m *PoolManager) GetSocketPool(proxyChain base.ProxyChain) *Pool {
	m.mu.Lock()
	defer m.mu.Unlock()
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
	m.pool = NewPoolWithUsedIdleTimeout(socketsPerProxyChain, socketsPerGroup, m.UsedIdleSocketTimeout)
	return m.pool
}
