// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_session.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"context"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
)

// SpdyStreamRequest owns an outstanding request until a stream is created.
type spdyStreamRequest struct {
	session  *spdySession
	stream   *spdyStream
	priority base.RequestPriority
	callback func(error)
}

func (r *spdyStreamRequest) StartRequest(ctx context.Context, priority base.RequestPriority, callback func(error)) error {
	session := r.session
	if err := ctx.Err(); err != nil {
		r.reset()
		return err
	}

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
	// A posted CompleteStreamRequest observes the cleared session in place
	// of Chromium's invalidated WeakPtr.
	r.reset()
}

func (r *spdyStreamRequest) ReleaseStream() spdy.ClientStream {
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
	*r = spdyStreamRequest{}
}

func (s *spdySession) NewStreamRequest() spdy.StreamRequest {
	return &spdyStreamRequest{session: s}
}
