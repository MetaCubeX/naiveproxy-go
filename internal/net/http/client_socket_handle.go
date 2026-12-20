// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go net.Conn adaptation of net/socket/client_socket_handle.cc and the
// HttpNetworkSession socket lifetime in NaiveProxy v154.0.8037.49-5.

package http

import (
	"context"
	"net"

	"github.com/metacubex/naiveproxy-go/internal/net/socket"
)

type ClientSocketHandle struct{ socket.ClientSocketHandle }

func (h *ClientSocketHandle) Conn() net.Conn {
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
		_ = h.Socket.Close()
	}
}

// WatchSocket interrupts a blocking operation when ctx is canceled.
// The host socket need not implement deadlines. Call the returned function
// before handing the socket back to its owner.
func WatchSocket(ctx context.Context, socket net.Conn) func() {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-stop:
		case <-ctx.Done():
			_ = socket.Close()
		}
	}()
	return func() { close(stop); <-done }
}
