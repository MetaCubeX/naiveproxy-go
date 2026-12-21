// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/client_socket_pool_manager.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"context"
	"net"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

// The proxy chain and its single pool are fixed by the URLRequestContext.
// Both NaiveConnection and PreambleGetter enter through this path.
func (s *NetworkSession) InitSocketHandleForHTTPRequest(ctx context.Context, endpoint url.SchemeHostPort, requestLoadFlags socket.LoadFlags, priority spdy.Priority, key base.NetworkAnonymizationKey, handle *ClientSocketHandle, callback func(error)) error {
	connectionGroup, err := socket.NewGroupID(endpoint, key)
	if err != nil {
		return err
	}
	pool := s.GetSocketPool()
	if pool == nil {
		return net.ErrClosed
	}
	respectLimits := true
	if requestLoadFlags&socket.LoadIgnoreLimits != 0 {
		respectLimits = false
	}
	connect := func(dial context.Context, state *socket.ConnectState, done socket.ConnectCallback) (socket.StreamSocket, error) {
		return s.startConnect(dial, endpoint, key, state, done)
	}
	return handle.Init(ctx, pool, connectionGroup, priority, respectLimits, connect, callback)
}
