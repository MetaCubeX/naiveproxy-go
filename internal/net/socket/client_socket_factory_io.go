// Copyright 2011 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go host binding for net/socket/client_socket_factory.h in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"context"
	"net"
	"net/netip"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
)

// The host dialer returns connected sockets. A single factory supplies
// both nested stream jobs and the QUIC session pool for this proxy.
type ClientSocketFactory interface {
	NewTransportConnectJob(context.Context, *chromium.SingleThreadTaskRunner) *ConnectJob
	NewSSLConnectJob(context.Context, *ssl.ClientContext, SSLSocketParams) *ConnectJob
	ResolveHost(context.Context) (ServiceEndpoint, error)
	DialEndpoint(context.Context, string, netip.AddrPort) (net.Conn, error)
}

// ServiceEndpoint retains one address and the HTTPS record metadata used
// by this client. They belong to a single resolution, including on ECH retry.
type ServiceEndpoint struct {
	netip.AddrPort
	ECHConfigList []byte
}

// Network binds the host resolver and socket factory to one configured proxy.
type Network struct {
	Resolve func(context.Context) (ServiceEndpoint, error)
	Dial    DialEndpoint
}

type DialEndpoint func(context.Context, string, netip.AddrPort) (net.Conn, error)

// A blocking host call returns its final result. ERR_IO_PENDING would
// leave the network sequence waiting for a callback that cannot arrive.
func (n Network) ResolveHost(ctx context.Context) (ServiceEndpoint, error) {
	endpoint, err := n.Resolve(ctx)
	if err == base.ERR_IO_PENDING {
		err = base.ERR_UNEXPECTED
	}
	return endpoint, err
}

func (n Network) DialEndpoint(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error) {
	conn, err := n.Dial(ctx, network, addr)
	if err == base.ERR_IO_PENDING {
		err = base.ERR_UNEXPECTED
	}
	return conn, err
}
