// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_session.cc in NaiveProxy v154.0.8037.49-5.

package http2

import (
	"context"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
)

// SpdyStreamRequest owns an outstanding request until a stream is created.
// The Go waiter retains the completion channel across Reset. All transitions
// run on the session sequence under Session.mu.
type streamRequest struct {
	session             *Session
	stream              *Stream
	priority            spdy.Priority
	done                chan struct{}
	waitForProxyConnect <-chan struct{}
	err                 error
}

func (r *streamRequest) startRequest(session *Session, priority spdy.Priority) error {
	r.session = session
	r.priority = priority

	// HttpProxyConnectJob::DoSpdyProxyCreateStream passes can_send_early=false.
	if rv := session.confirmHandshake(); rv != nil {
		return rv
	}
	stream, rv := session.tryCreateStream(r)
	if rv != nil {
		if rv == base.ERR_IO_PENDING {
			r.done = make(chan struct{})
		}
		return rv
	}

	r.reset()
	r.stream = stream
	return nil
}

func (r *streamRequest) cancelRequest() {
	if r.session != nil {
		r.session.cancelStreamRequest(r)
	}
	// A posted CompleteStreamRequest observes the cleared session in place
	// of Chromium's invalidated WeakPtr.
	r.reset()
}

func (r *streamRequest) ReleaseStream() spdy.ClientStream {
	stream := r.stream
	r.reset()
	return stream
}

func (r *streamRequest) onRequestCompleteSuccess(stream *Stream) {
	done := r.done
	r.reset()
	r.stream = stream
	close(done)
}

func (r *streamRequest) onRequestCompleteFailure(rv error) {
	done := r.done
	r.reset()
	r.err = rv
	close(done)
}

func (r *streamRequest) reset() {
	*r = streamRequest{}
}

// NewStreamRequest reserves the interval between the pool lookup and
// StartRequest. On Chromium's network sequence an idle sweep cannot run
// between those steps.
func (s *Session) NewStreamRequest() spdy.StreamRequest {
	s.mu.Lock()
	r := &streamRequest{session: s}
	// A second job may find the new session while its owner is still
	// reserving the first stream or preparing its CONNECT headers.
	if s.startingStreams != 0 || len(s.createdStreams) != 0 {
		r.waitForProxyConnect = s.proxyConnectDone
	}
	s.startingStreams++
	s.mu.Unlock()
	return r
}

// StartRequest adapts the completion callback to the blocking Go caller.
// On synchronous success onQueued is deferred until the HEADERS write.
func (r *streamRequest) StartRequest(ctx context.Context, priority spdy.Priority, onQueued func()) error {
	s := r.session
	if r.waitForProxyConnect != nil {
		select {
		case <-r.waitForProxyConnect:
		case <-s.done:
		case <-ctx.Done():
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.startingStreams--
	if err := ctx.Err(); err != nil {
		r.reset()
		return err
	}
	rv := r.startRequest(s, priority)
	if rv == base.ERR_IO_PENDING {
		rv = r.waitForCompletion(ctx, s, onQueued)
		onQueued = nil
	}
	if rv != nil {
		r.cancelRequest()
		return rv
	}
	if r.stream.isClosed() {
		err := r.stream.err
		r.reset()
		if err != nil {
			return err
		}
		return base.ERR_CONNECTION_CLOSED
	}
	r.stream.onQueued = onQueued
	return nil
}

// Called under Session.mu. A Go cancellation can race an already posted
// completion. Reclaim a stream acquired in that interval before returning.
func (r *streamRequest) waitForCompletion(ctx context.Context, s *Session, onQueued func()) error {
	ready := r.done
	s.mu.Unlock()
	if onQueued != nil {
		onQueued()
	}
	select {
	case <-ready:
	case <-ctx.Done():
	case <-s.done:
	}
	s.mu.Lock()
	if err := ctx.Err(); err != nil {
		if r.stream != nil {
			r.stream.cancel(base.ERR_ABORTED)
		}
		return err
	}
	if r.err != nil {
		return r.err
	}
	if r.session != nil {
		// A transport shutdown can drop a posted task before it runs.
		if s.errorOnClose != nil {
			return s.errorOnClose
		}
		return base.ERR_CONNECTION_CLOSED
	}
	return nil
}
