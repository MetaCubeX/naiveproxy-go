// Copyright 2025 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go socket and callback binding for net/tools/naive/preamble_getter.cc
// in NaiveProxy v154.0.8037.49-5.

package naive

import (
	"context"
	"sync"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http"
)

// An outstanding pool request and its caller can be canceled independently
// of the transport. Only one goroutine drives a Request's state machine.
type preambleJob struct {
	once   sync.Once
	cancel context.CancelFunc
	ready  chan struct{}
	result error
}

// The waiter reads the result after finishJob returns the handle to
// the request and closes ready. The callback never blocks the I/O loop.
func (job *preambleJob) complete(result error) { job.result = result }

// Only the first root request waits for the response. Other GETs
// return as soon as their own socket request is queued.
func (g *preambleGetter) submit(ctx context.Context, index int, wait bool) error {
	g.mu.Lock()
	return g.submitLocked(ctx, index, wait)
}

// Start owns the slot until Init has registered the request. Release
// g.mu before waiting for either submission or completion.
func (g *preambleGetter) submitLocked(ctx context.Context, index int, wait bool) error {
	if err := g.ctx.Err(); err != nil {
		g.mu.Unlock()
		return err
	}
	if err := ctx.Err(); err != nil {
		g.mu.Unlock()
		return err
	}
	req := g.requests[index]
	// A canceled reader may still be unwinding. Leave its buffer and
	// callback with it when replacing the request.
	if req.pending != nil {
		g.cancelJob(req, false)
		req = &preambleRequest{index: index, path: req.path, ext: req.ext, lastContent: req.lastContent}
		g.requests[index] = req
	}
	parent := g.ctx
	if wait {
		parent = ctx
	}
	jobCtx, cancel := context.WithCancel(parent)
	job := &preambleJob{cancel: cancel, ready: make(chan struct{})}
	req.pending = job
	g.wg.Add(1)
	var callback func(error)
	var onQueued func()
	if wait {
		callback = job.complete
	} else {
		onQueued = job.signal
	}

	rv := g.start(jobCtx, callback, index, onQueued)
	if rv != base.ERR_IO_PENDING {
		req.callback = nil
		req.pending = nil
		g.mu.Unlock()
		cancel()
		g.wg.Done()
		return rv
	}
	g.mu.Unlock()
	select {
	case <-job.ready:
		return job.result
	case <-ctx.Done():
		if wait {
			g.mu.Lock()
			if req.pending == job {
				g.cancelJob(req, true)
			}
			g.mu.Unlock()
		}
		return ctx.Err()
	case <-g.ctx.Done():
		return g.ctx.Err()
	}
}

func (job *preambleJob) signal() {
	job.once.Do(func() { close(job.ready) })
}

func (g *preambleGetter) onSocketComplete(ctx context.Context, req *preambleRequest, rv error) {
	defer g.wg.Done()
	// Only the pool callback owns the request once cancellation loses the
	// handoff. DoCallback consumes the callback before finishJob publishes it.
	wait := req.callback != nil
	if rv != nil {
		g.onIOComplete(ctx, req, rv)
	} else {
		stop := http.WatchSocket(ctx, req.serverSocketHandle.Conn())
		g.onIOComplete(ctx, req, nil)
		stop()
	}
	job := g.finishJob(ctx, req)
	// The pool may assign a different job's socket to this request. Only
	// the submission itself may signal a nonblocking Start.
	if wait {
		job.signal()
	}
}

func (g *preambleGetter) finishJob(ctx context.Context, req *preambleRequest) *preambleJob {
	req.upstream = nil
	g.mu.Lock()
	job := req.pending
	req.pending = nil
	current := g.requests[req.index] == req
	switch {
	case current && g.ctx.Err() != nil:
		// reset owns the request vector, including this handle. Replaced
		// requests are outside the vector and must still release their slot.
	case current && req.serverSocketHandle.Socket != nil && ctx.Err() == nil:
		// The handle retains its slot even when its stream has ended.
		req.serverSocketHandle.HoldPreambleSocket()
	default:
		g.resetHandle(req)
	}
	g.mu.Unlock()
	job.cancel()
	return job
}

func (g *preambleGetter) cancelJob(req *preambleRequest, cancelConnectJob bool) {
	job := req.pending
	job.cancel()
	if req.serverSocketHandle.CancelRequest(cancelConnectJob) {
		req.pending = nil
		g.doCallback(req, context.Canceled)
		job.signal()
		g.wg.Done()
	}
}

func (g *preambleGetter) resetHandle(req *preambleRequest) {
	h := &req.serverSocketHandle
	if h.Socket != nil {
		_ = h.Socket.Close()
	}
	h.Reset()
}

func (g *preambleGetter) releaseClosedStreams() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, req := range g.requests {
		if req.pending == nil {
			req.serverSocketHandle.ReleaseClosedStream()
		}
	}
}

// Replacing a tunnel destroys its getter. Ordinary ClientSocketHandle
// destruction releases idle sockets and lets surplus jobs finish. Explicit
// host shutdown disconnects the held sockets and cancels their jobs.
func (g *preambleGetter) retire() { g.reset(false) }
func (g *preambleGetter) close()  { g.reset(true) }

func (g *preambleGetter) reset(disconnect bool) {
	g.cancel()
	g.mu.Lock()
	for i := len(g.requests) - 1; i >= 0; i-- {
		req := g.requests[i]
		if req.pending != nil {
			g.cancelJob(req, disconnect)
		}
	}
	g.mu.Unlock()
	g.wg.Wait()
	g.mu.Lock()
	requests := g.requests
	g.requests = nil
	g.mu.Unlock()
	// libc++ destroys vector<unique_ptr<Request>> from the end. Releasing
	// a handle can immediately make a pool slot available to another group.
	for i := len(requests) - 1; i >= 0; i-- {
		req := requests[i]
		if disconnect {
			g.resetHandle(req)
		} else {
			req.serverSocketHandle.Reset()
		}
	}
}
