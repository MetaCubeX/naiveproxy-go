// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5.

package quic

import (
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
)

type streamRequestState uint8

const (
	stateNone streamRequestState = iota
	stateWaitForConfirmation
	stateWaitForConfirmationComplete
	stateRequestStream
	stateRequestStreamComplete
)

// The handle owns its StreamRequest until ReleaseStream. The session queues
// the same request when stream credit is exhausted.
type streamRequest struct {
	session          *SessionHandle
	stream           *streamHandle
	nextState        streamRequestState
	callback         func(error)
	pendingStartTime time.Time
}

// StreamRequest::~StreamRequest. Cancel a stream acquired but not yet
// released, then remove any pending stream-credit request.
func (r *streamRequest) close() {
	r.callback = nil
	if r.stream != nil {
		r.stream.Reset(core.StreamCancelled)
		r.stream.Close()
		r.stream = nil
	}
	if r.session != nil {
		r.session.cancelRequest(r)
	}
}

func (r *streamRequest) startRequest(callback func(error)) error {
	if !r.session.IsConnected() {
		return base.ERR_CONNECTION_CLOSED
	}
	r.nextState = stateWaitForConfirmation
	rv := r.doLoop(nil)
	if rv == base.ERR_IO_PENDING {
		r.callback = callback
	}
	return rv
}

func (r *streamRequest) releaseStream() *streamHandle {
	chromium.Check(r.stream != nil, "missing QUIC stream handle")
	stream := r.stream
	r.stream = nil
	return stream
}

func (r *streamRequest) onRequestCompleteSuccess(stream *streamHandle) {
	r.stream = stream
	if r.callback != nil {
		r.doCallback(nil)
	}
}

func (r *streamRequest) onRequestCompleteFailure(rv error) {
	if r.callback != nil {
		// The posted task holds a weak request in Chromium. Closing the
		// handle drops the request before this task can run.
		r.session.runner.PostTask(func() {
			if r.session.streamRequest == r {
				r.doCallback(rv)
			}
		})
	}
}

func (r *streamRequest) doCallback(rv error) {
	chromium.Check(rv != base.ERR_IO_PENDING, "QUIC stream request completed with pending I/O")
	chromium.Check(r.callback != nil, "missing QUIC stream request callback")
	callback := r.callback
	r.callback = nil
	callback(rv)
}

func (r *streamRequest) doLoop(rv error) error {
	for {
		state := r.nextState
		r.nextState = stateNone
		switch state {
		case stateWaitForConfirmation:
			chromium.Check(rv == nil, "unexpected error before confirmation")
			rv = r.doWaitForConfirmation()
		case stateWaitForConfirmationComplete:
			rv = r.doWaitForConfirmationComplete(rv)
		case stateRequestStream:
			chromium.Check(rv == nil, "unexpected error before stream request")
			rv = r.doRequestStream()
		case stateRequestStreamComplete:
			rv = r.doRequestStreamComplete(rv)
		default:
			panic("invalid StreamRequest state")
		}
		if r.nextState == stateNone || rv == base.ERR_IO_PENDING {
			return rv
		}
	}
}

func (r *streamRequest) doWaitForConfirmation() error {
	r.nextState = stateWaitForConfirmationComplete
	// HttpProxyConnectJob passes false, and QuicParams::disable_gquic_zero_rtt
	// defaults to false. CryptoConnect already applied the pool policy.
	return nil
}

func (r *streamRequest) doWaitForConfirmationComplete(rv error) error {
	if rv != nil {
		return rv
	}
	r.nextState = stateRequestStream
	return nil
}

func (r *streamRequest) doRequestStream() error {
	r.nextState = stateRequestStreamComplete
	return r.session.tryCreateStream(r)
}

func (r *streamRequest) doRequestStreamComplete(rv error) error {
	return rv
}
