// Copyright 2025 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go socket and callback binding for net/tools/naive/preamble_getter.cc
// in NaiveProxy v154.0.8037.49-5.

package naive

import (
	"io"

	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
)

// PreambleGetter::PreambleGetterSourceStream reads directly from the socket.
// FilterSourceStream represents EOF by a successful zero-byte read.
type preambleGetterSourceStream struct {
	socket netbase.AsyncStream
}

func (s *preambleGetterSourceStream) ReadData(dest []byte, callback func(int, error)) (int, error) {
	n, err := s.socket.ReadAsync(dest, func(n int, err error) {
		callback(n, sourceStreamResult(err))
	})
	return n, sourceStreamResult(err)
}

func sourceStreamResult(err error) error {
	if err == io.EOF {
		return nil
	}
	return err
}

// One binding per Start, as with BindOnce and a weak getter. Clearing
// getter invalidates both pending completions before the slot is reused.
type preambleJob struct {
	getter *preambleGetter
	index  int
}

func (job *preambleJob) onConnectComplete(result error) {
	job.onIOComplete(0, result)
}

func (job *preambleJob) onIOComplete(n int, err error) {
	if g := job.getter; g != nil && g.ctx.Err() == nil {
		g.onIOComplete(job.index, n, err)
	}
}

func (g *preambleGetter) beginJob(preambleIndex int) (*preambleRequest, error) {
	if err := g.ctx.Err(); err != nil {
		return nil, err
	}
	req := g.requests[preambleIndex]
	if req.pending != nil {
		g.cancelJob(req, false)
	}
	req.pending = &preambleJob{getter: g, index: preambleIndex}
	return req, nil
}

func (g *preambleGetter) finishJob(req *preambleRequest) {
	req.upstream = nil
	req.pending.getter = nil
	req.pending = nil
	if req.serverSocketHandle.Socket != nil && g.ctx.Err() == nil {
		// The request holds its pool slot even after the stream ends.
		if idle, ok := req.serverSocketHandle.Socket.(interface{ ObserveIdleTransport() }); ok {
			idle.ObserveIdleTransport()
		}
		req.releaseClosedStream()
	}
}

func (g *preambleGetter) cancelJob(req *preambleRequest, cancelConnectJob bool) {
	req.pending.getter = nil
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
