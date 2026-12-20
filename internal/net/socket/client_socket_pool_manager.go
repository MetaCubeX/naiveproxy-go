// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/client_socket_pool_manager.cc in NaiveProxy v154.0.8037.49-5.

package socket

import "time"

// Default limits for HttpNetworkSession::SocketPoolType::kNormal.
// Naive overrides all four before any requests are made. Keep the
// overrides local to this client instead of changing process globals.
const (
	socketSoftCapPerPool    = 256
	maxSocketsPerGroup      = 6
	maxSocketsPerProxyChain = 128
)

// PoolLimits keeps the normal pool's process-wide settings local to a client.
type PoolLimits struct {
	SocketSoftCapPerPool    int
	MaxSocketsPerProxyChain int
	MaxSocketsPerGroup      int
	UsedIdleSocketTimeout   time.Duration
}
