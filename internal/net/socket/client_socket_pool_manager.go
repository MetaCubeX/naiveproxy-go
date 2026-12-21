// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/client_socket_pool_manager.cc in NaiveProxy v154.0.8037.49-5.

package socket

import "time"

// The normal pool defaults in ClientSocketPoolManager. Naive replaces
// all four values before creating the session. Each client gets a copy.
var normalPoolLimits = PoolLimits{
	SocketSoftCapPerPool:    256,
	MaxSocketsPerGroup:      6,
	MaxSocketsPerProxyChain: 128,
	UsedIdleSocketTimeout:   usedIdleSocketTimeout,
}

// PoolLimits keeps the normal pool's process-wide settings local to a client.
type PoolLimits struct {
	SocketSoftCapPerPool    int
	MaxSocketsPerProxyChain int
	MaxSocketsPerGroup      int
	UsedIdleSocketTimeout   time.Duration
}
