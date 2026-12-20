// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/client_socket_handle.cc in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"context"
	"sync/atomic"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
)

type StreamSocket interface {
	Close() error
	IsConnectedAndIdle() bool
}

type ConnectFunc func(context.Context, *ConnectState) (StreamSocket, error)

// One owner initializes and releases a handle. An asynchronous completion
// transfers ownership of its socket to the callback. CancelRequest returns
// true only when it removed the request before that transfer.
type ClientSocketHandle struct {
	initialized bool
	Socket      StreamSocket
	// An asynchronous failure can clear the pool while its caller is
	// trying to cancel. All other pending state is protected by pool.mu.
	pool     atomic.Pointer[Pool]
	group    *group
	callback func(error)
}

func (h *ClientSocketHandle) passSocket() StreamSocket {
	socket := h.Socket
	h.Socket = nil
	return socket
}

func (h *ClientSocketHandle) Init(ctx context.Context, pool *Pool, id GroupID, priority spdy.Priority, respectLimits bool, connect ConnectFunc, onQueued func(), callback func(error)) error {
	if !id.destination.IsValid() {
		panic("invalid socket group destination")
	}
	if callback == nil {
		panic("socket request requires a callback")
	}
	h.Reset()

	// The pool must not post a completion between RequestSocket and
	// registration of the caller's callback.
	pool.mu.Lock()
	h.pool.Store(pool)
	rv, stalled := pool.requestSocket(id, &Request{
		handle: h, priority: priority, respectLimits: respectLimits, ctx: ctx, connect: connect,
	})
	if rv == base.ERR_IO_PENDING {
		h.callback = callback
	} else {
		h.handleInitCompletion(rv)
	}
	pool.unlock()
	if stalled && onQueued != nil {
		onQueued()
	}
	return rv
}

// CancelRequest may race the asynchronous completion after Init returns.
// When cancellation loses, wait for the callback before reusing the handle.
func (h *ClientSocketHandle) CancelRequest(cancelConnectJob bool) bool {
	p := h.pool.Load()
	if p == nil {
		return false
	}
	p.mu.Lock()
	defer p.unlock()
	if h.pool.Load() != p || h.initialized {
		return false
	}
	return h.resetInternal(true, cancelConnectJob)
}

// NaiveConnection disconnects the socket before releasing it. A preamble
// may instead return a connected socket for another Start on the same key.
func (h *ClientSocketHandle) Reset() {
	if p := h.pool.Load(); p != nil {
		p.mu.Lock()
		if h.pool.Load() == p {
			h.resetInternal(true, false)
		}
		p.unlock()
	}
}

// onIOComplete consumes the pending callback before committing the result.
// The pool runs the returned callback after unlocking so it can reuse h.
func (h *ClientSocketHandle) onIOComplete(result error) func(error) {
	callback := h.callback
	h.callback = nil
	h.handleInitCompletion(result)
	return callback
}

func (h *ClientSocketHandle) handleInitCompletion(result error) {
	if result == base.ERR_IO_PENDING {
		panic("pending socket request cannot complete")
	}
	if result != nil {
		if h.Socket == nil {
			h.resetInternal(false, false)
		} else {
			h.initialized = true
		}
		return
	}
	h.initialized = true
}

func (h *ClientSocketHandle) resetInternal(cancel, cancelConnectJob bool) bool {
	canceled := false
	if pool := h.pool.Load(); pool != nil {
		if h.initialized {
			if h.Socket != nil {
				pool.releaseSocket(h.group, h.passSocket(), false)
			}
		} else if cancel {
			canceled = pool.cancelRequest(h, cancelConnectJob)
		}
	}
	h.initialized = false
	h.Socket = nil
	h.group = nil
	h.callback = nil
	h.pool.Store(nil)
	return canceled
}
