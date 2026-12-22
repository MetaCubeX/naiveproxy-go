// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_session.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"context"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// SpdyStreamRequest owns an outstanding request until a stream is created.
type spdyStreamRequest struct {
	session    *spdySession
	stream     *spdyStream
	priority   base.RequestPriority
	callback   func(error)
	generation uint64
}

func (r *spdyStreamRequest) StartRequest(ctx context.Context, session *spdySession, priority base.RequestPriority, callback func(error)) error {
	if err := ctx.Err(); err != nil {
		r.reset()
		return err
	}

	r.session = session
	r.priority = priority
	r.callback = callback

	// HttpProxyConnectJob::DoSpdyProxyCreateStream passes can_send_early=false.
	if rv := session.confirmHandshake(); rv != nil {
		return rv
	}
	stream, rv := session.tryCreateStream(r)
	if rv != nil {
		return rv
	}

	r.reset()
	r.stream = stream
	return nil
}

func (r *spdyStreamRequest) CancelRequest() {
	if s := r.session; s != nil {
		s.cancelStreamRequest(r)
	}
	r.reset()
	// Invalidate posted CompleteStreamRequest tasks even if StartRequest
	// reuses this object before they run.
	r.generation++
}

func (r *spdyStreamRequest) ReleaseStream() *spdyStream {
	stream := r.stream
	r.reset()
	return stream
}

func (r *spdyStreamRequest) onRequestCompleteSuccess(stream *spdyStream) {
	callback := r.callback
	r.reset()
	r.stream = stream
	if callback != nil {
		callback(nil)
	}
}

func (r *spdyStreamRequest) onRequestCompleteFailure(rv error) {
	callback := r.callback
	r.reset()
	if callback != nil {
		callback(rv)
	}
}

func (r *spdyStreamRequest) reset() {
	*r = spdyStreamRequest{generation: r.generation}
}
