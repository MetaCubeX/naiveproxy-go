// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go net.Conn adaptation of net/socket/client_socket_handle.cc and the
// HttpNetworkSession socket lifetime in NaiveProxy v154.0.8037.49-5.

package http

import (
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
)

type ClientSocketHandle struct{ socket.ClientSocketHandle }

func (h *ClientSocketHandle) Conn() base.StreamSocket {
	return h.Socket.(proxyClientSocket)
}

func (h *ClientSocketHandle) HoldPreambleSocket() {
	if idle, ok := h.Socket.(interface{ ObserveIdleTransport() }); ok {
		idle.ObserveIdleTransport()
	}
	h.ReleaseClosedStream()
}

func (h *ClientSocketHandle) ReleaseClosedStream() {
	if h.Socket != nil && !h.Socket.(proxyClientSocket).IsConnected() {
		h.Disconnect()
	}
}

// HTTP/1 sockets dispatch their host Close. A multiplexed socket drops
// just its stream, leaving the transport with its session pool.
func (h *ClientSocketHandle) Disconnect() {
	if h.Socket != nil {
		_ = h.Socket.Close()
	}
}
