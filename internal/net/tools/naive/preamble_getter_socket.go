// Copyright 2025 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go socket and callback binding for net/tools/naive/preamble_getter.cc
// in NaiveProxy v154.0.8037.49-5.

package naive

import "context"

// The callback, read buffer and handle belong to one invocation of Start.
// A replacement invalidates outstanding host completions through its context.
type preambleJob struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func (g *preambleGetter) finishJob(req *preambleRequest) {
	req.upstream = nil
	job := req.pending
	req.pending = nil
	if req.serverSocketHandle.Socket != nil && job.ctx.Err() == nil {
		// The request holds its pool slot even after the stream ends.
		req.serverSocketHandle.HoldPreambleSocket()
	}
	job.cancel()
}

func (g *preambleGetter) cancelJob(req *preambleRequest, cancelConnectJob bool) {
	req.pending.cancel()
	req.pending = nil
	req.upstream, req.readBuffer, req.callback = nil, nil, nil
	if !req.serverSocketHandle.CancelRequest(cancelConnectJob) {
		g.resetHandle(req)
	}
}

func (g *preambleGetter) resetHandle(req *preambleRequest) {
	h := &req.serverSocketHandle
	h.Disconnect()
	h.Reset()
}

func (g *preambleGetter) releaseClosedStreams() {
	for _, req := range g.requests {
		if req.pending == nil {
			req.serverSocketHandle.ReleaseClosedStream()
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
			g.resetHandle(req)
		} else {
			req.serverSocketHandle.Reset()
		}
	}
	g.requests = nil
}
