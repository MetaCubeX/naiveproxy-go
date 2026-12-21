// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go I/O for net/quic/quic_session_pool.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"context"
	"net"
	"net/netip"
	"reflect"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// ConnectAndConfigureSocket uses the pool's host dialer both for the
// original connection and for a probe to the same resolved peer. Post
// even immediate failures to the owning sequence, as with ConnectAsync.
func (p *QuicSessionPool) ConnectAndConfigureSocket(ctx context.Context, callback func(net.Conn, error), addr netip.AddrPort, current net.Conn) {
	go func() {
		udp, rv := p.configureSocket(ctx, addr, current)
		if !p.Runner.PostTask(func() { callback(udp, rv) }) && udp != nil {
			_ = udp.Close()
		}
	}()
}

// QuicSessionPool::ConfigureSocket. The host dialer creates and connects
// the socket, including any platform socket options. net.Conn provides no
// socket tags, DF, ECN or buffer-size controls.
func (p *QuicSessionPool) configureSocket(ctx context.Context, addr netip.AddrPort, current net.Conn) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	socket, rv := p.Dial(ctx, "udp", addr)
	// The dialer must return a fresh socket. Never close the active path
	// if it is inadvertently returned for a port migration probe.
	if current != nil && socket != nil && reflect.ValueOf(socket).Comparable() && socket == current {
		return nil, base.ERR_UNEXPECTED
	}
	if rv == base.ERR_IO_PENDING {
		rv = base.ERR_UNEXPECTED
	}
	if rv == nil {
		rv = ctx.Err()
	}
	if rv != nil {
		if socket != nil {
			_ = socket.Close()
		}
		return nil, rv
	}
	return socket, nil
}
