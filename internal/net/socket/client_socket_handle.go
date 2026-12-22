// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/client_socket_handle.cc in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"context"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

type StreamSocket interface {
	base.StreamSocket
	IsConnected() bool
	IsConnectedAndIdle() bool
}

// A request supplies the construction parameters, not a preconnected socket.
// A backup attempt gets a fresh job with the same proxy and partition key.
type ConnectJobFactory func(context.Context) *ConnectJob

// One owner initializes and releases a handle. An asynchronous completion
// transfers ownership of its socket to the callback. CancelRequest returns
// true only when it removed the request before that transfer.
type ClientSocketHandle struct {
	initialized bool
	Socket      StreamSocket
	pool        *Pool
	group       *group
	callback    func(error)
}

func (h *ClientSocketHandle) passSocket() StreamSocket {
	socket := h.Socket
	h.Socket = nil
	return socket
}

func (h *ClientSocketHandle) Init(ctx context.Context, pool *Pool, id GroupID, priority base.RequestPriority, respectLimits bool, createJob ConnectJobFactory, callback func(error)) error {
	chromium.Check(id.destination.IsValid(), "invalid socket group destination")
	chromium.Check(callback != nil, "socket request requires a callback")
	h.Reset()

	// A posted result cannot overtake callback registration on this sequence.
	h.pool = pool
	rv := pool.requestSocket(id, &Request{
		handle: h, priority: priority, respectLimits: respectLimits, ctx: ctx, createJob: createJob,
	})
	if rv == base.ERR_IO_PENDING {
		h.callback = callback
	} else {
		h.handleInitCompletion(rv)
	}
	return rv
}

// CancelRequest and completion run on the same sequence. A callback
// already in the queue can still be invalidated before it runs.
func (h *ClientSocketHandle) CancelRequest(cancelConnectJob bool) bool {
	if h.pool == nil || h.initialized {
		return false
	}
	return h.resetInternal(true, cancelConnectJob)
}

// NaiveConnection disconnects the socket before releasing it. A preamble
// may instead return a connected socket for another Start on the same key.
func (h *ClientSocketHandle) Reset() {
	h.resetInternal(true, false)
}

// ResetAndCloseSocket discards a connected socket and cancels a pending
// connect job when no other request is waiting for it.
func (h *ClientSocketHandle) ResetAndCloseSocket() {
	if h.initialized && h.Socket != nil {
		_ = h.Socket.Close()
	}
	h.resetInternal(true, true)
}

// Commit the result before the callback can reuse this handle.
func (h *ClientSocketHandle) onIOComplete(result error) {
	callback := h.callback
	h.callback = nil
	h.handleInitCompletion(result)
	callback(result)
}

func (h *ClientSocketHandle) handleInitCompletion(result error) {
	chromium.Check(result != base.ERR_IO_PENDING, "pending socket request cannot complete")
	if result != nil {
		if h.Socket == nil {
			h.resetInternal(false, false)
		} else {
			h.initialized = true
		}
		return
	}
	h.initialized = true
	chromium.Check(h.group != nil, "socket pool did not assign a group")
}

func (h *ClientSocketHandle) resetInternal(cancel, cancelConnectJob bool) bool {
	canceled := false
	pool := h.pool
	if pool != nil {
		if h.initialized {
			if h.Socket != nil {
				// Only ResetAndCloseSocket passes true for an initialized
				// handle. It has already disconnected the socket.
				pool.releaseSocket(h.group, h.passSocket(), cancelConnectJob)
			}
		} else if cancel {
			canceled = pool.cancelRequest(h, cancelConnectJob)
		}
	}
	h.initialized = false
	h.Socket = nil
	h.group = nil
	h.callback = nil
	h.pool = nil
	return canceled
}
