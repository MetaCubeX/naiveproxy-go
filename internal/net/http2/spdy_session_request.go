// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_session.cc in NaiveProxy v154.0.8037.49-5.

package http2

import (
	"context"

	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
)

// SpdyStreamRequest owns an outstanding request until a stream is created.
type streamRequest struct {
	session  *Session
	stream   *Stream
	priority spdy.Priority
	callback func(error)
}

func (r *streamRequest) StartRequest(ctx context.Context, priority spdy.Priority, callback func(error)) error {
	session := r.session
	session.mu.Lock()
	defer session.mu.Unlock()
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

func (r *streamRequest) CancelRequest() {
	if s := r.session; s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.cancelStreamRequest(r)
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
	s, callback := r.session, r.callback
	r.reset()
	r.stream = stream
	if callback != nil {
		s.mu.Unlock()
		callback(nil)
		s.mu.Lock()
	}
}

func (r *streamRequest) onRequestCompleteFailure(rv error) {
	s, callback := r.session, r.callback
	r.reset()
	if callback != nil {
		s.mu.Unlock()
		callback(rv)
		s.mu.Lock()
	}
}

func (r *streamRequest) reset() {
	*r = streamRequest{}
}

func (s *Session) NewStreamRequest() spdy.StreamRequest {
	return &streamRequest{session: s}
}
