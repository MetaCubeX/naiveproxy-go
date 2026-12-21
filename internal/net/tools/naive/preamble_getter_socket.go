// Copyright 2025 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go socket and callback binding for net/tools/naive/preamble_getter.cc
// in NaiveProxy v154.0.8037.49-5.

package naive

import (
	"context"
	"io"

	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
)

// The socket is a Go Reader. When it supplies a prefix and an error
// together, deliver the error on the next SourceStream read.
type preambleGetterSourceStream struct {
	socket           netbase.AsyncStream
	pendingReadError error
	dest             []byte
	callback         func(int, error)
}

func (s *preambleGetterSourceStream) ReadData(dest []byte, callback func(int, error)) (int, error) {
	if len(dest) == 0 {
		return 0, nil
	}
	if err := s.pendingReadError; err != nil {
		s.pendingReadError = nil
		return s.readResult(0, err)
	}
	for {
		n, err := s.socket.ReadAsync(dest, s.onReadComplete)
		if err == netbase.ERR_IO_PENDING {
			s.dest, s.callback = dest, callback
			return 0, err
		}
		if n != 0 || err != nil {
			return s.readResult(n, err)
		}
	}
}

func (s *preambleGetterSourceStream) onReadComplete(n int, err error) {
	dest, callback := s.dest, s.callback
	s.dest, s.callback = nil, nil
	// A Go Reader may report no progress before the first bytes.
	if n == 0 && err == nil {
		n, err = s.ReadData(dest, callback)
		if err != netbase.ERR_IO_PENDING {
			callback(n, err)
		}
		return
	}
	callback(s.readResult(n, err))
}

func (s *preambleGetterSourceStream) readResult(n int, err error) (int, error) {
	if n > 0 {
		s.pendingReadError = err
		return n, nil
	}
	if err == io.EOF {
		return 0, nil
	}
	return 0, err
}

// The callback, read buffer and handle belong to one invocation of Start.
// A replacement invalidates outstanding host completions through its context.
type preambleJob struct {
	ctx          context.Context
	cancel       context.CancelFunc
	onIOComplete func(int, error)
}

// Bind one request index for the connect and all reads in this Start.
// A queued completion must not address a replacement or a retired slot.
func (g *preambleGetter) beginJob(preambleIndex int) (*preambleRequest, error) {
	if err := g.ctx.Err(); err != nil {
		return nil, err
	}
	req := g.requests[preambleIndex]
	if req.pending != nil {
		g.cancelJob(req, false)
	}
	ctx, cancel := context.WithCancel(g.ctx)
	job := &preambleJob{ctx: ctx, cancel: cancel}
	job.onIOComplete = func(n int, err error) {
		if req.pending == job && job.ctx.Err() == nil {
			g.onIOComplete(preambleIndex, n, err)
		}
	}
	req.pending = job
	return req, nil
}

func (g *preambleGetter) finishJob(req *preambleRequest) {
	req.upstream = nil
	job := req.pending
	req.pending = nil
	if req.serverSocketHandle.Socket != nil && job.ctx.Err() == nil {
		// The request holds its pool slot even after the stream ends.
		if idle, ok := req.serverSocketHandle.Socket.(interface{ ObserveIdleTransport() }); ok {
			idle.ObserveIdleTransport()
		}
		req.releaseClosedStream()
	}
	job.cancel()
}

func (g *preambleGetter) cancelJob(req *preambleRequest, cancelConnectJob bool) {
	req.pending.cancel()
	req.pending = nil
	req.upstream, req.readBuffer, req.callback = nil, nil, nil
	h := &req.serverSocketHandle
	if !cancelConnectJob && h.CancelRequest(false) {
		return
	}
	h.ResetAndCloseSocket()
}

func (req *preambleRequest) releaseClosedStream() {
	if socket := req.serverSocketHandle.Socket; socket != nil && !socket.IsConnected() {
		_ = socket.Close()
	}
}

func (g *preambleGetter) releaseClosedStreams() {
	for _, req := range g.requests {
		if req.pending == nil {
			req.releaseClosedStream()
		}
	}
}

// Reset invalidates posted callbacks before destroying the handles in
// reverse order. Retirement can return idle sockets to the pool.
func (g *preambleGetter) reset(disconnect bool) {
	g.cancel()
	for i := len(g.requests) - 1; i >= 0; i-- {
		req := g.requests[i]
		if req.pending != nil {
			g.cancelJob(req, disconnect)
		} else if disconnect {
			req.serverSocketHandle.ResetAndCloseSocket()
		} else {
			req.serverSocketHandle.Reset()
		}
	}
	g.requests = nil
}
