// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/client_socket_pool_manager.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"context"
	"net"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

// InitSocketHandleForHTTPRequest follows InitSocketPoolHelper for Naive's
// fixed proxy chain, normal socket pool and zero preconnect streams.
func (s *NetworkSession) InitSocketHandleForHTTPRequest(ctx context.Context, endpoint url.SchemeHostPort, requestLoadFlags socket.LoadFlags, priority base.RequestPriority, key base.NetworkAnonymizationKey, handle *socket.ClientSocketHandle, callback func(error)) error {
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
	createJob := func(dial context.Context) *socket.ConnectJob {
		params := s.createProxyParams(base.HostPortPairFromSchemeHostPort(endpoint), s.Chain.Length()-1, key)
		return &newHTTPProxyConnectJob(dial, s, params).ConnectJob
	}
	return handle.Init(ctx, pool, connectionGroup, priority, respectLimits, createJob, callback)
}
