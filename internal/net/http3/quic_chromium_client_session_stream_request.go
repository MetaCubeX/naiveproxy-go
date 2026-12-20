// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5.

package http3

import (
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

// The session handle owns this request until ReleaseStream. The transport
// queues the same request when stream credit is exhausted.
type streamRequest struct {
	session   *SessionHandle
	stream    *streamHandle
	nextState streamRequestState
	callback  func(error)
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
	if r.stream == nil {
		panic("missing QUIC stream handle")
	}
	stream := r.stream
	r.stream = nil
	return stream
}

func (r *streamRequest) OnRequestCompleteSuccess(raw *core.Stream) {
	r.stream = r.session.session.createOutgoingReliableStreamImpl(raw).createHandle()
	if r.callback != nil {
		r.doCallback(nil)
	}
}

func (r *streamRequest) OnRequestCompleteFailure(rv error) {
	if r.callback != nil {
		// Avoid reentrancy into a closing session. CancelRequest clears
		// the callback if its owner disconnects before the task runs.
		r.session.session.runner.PostTask(func() { r.doCallback(rv) })
	}
}

func (r *streamRequest) doCallback(rv error) {
	if callback := r.callback; callback != nil {
		r.callback = nil
		callback(rv)
	}
}

func (r *streamRequest) doLoop(rv error) error {
	for {
		state := r.nextState
		r.nextState = stateNone
		switch state {
		case stateWaitForConfirmation:
			if rv != nil {
				panic("unexpected error before confirmation")
			}
			rv = r.doWaitForConfirmation()
		case stateWaitForConfirmationComplete:
			rv = r.doWaitForConfirmationComplete(rv)
		case stateRequestStream:
			if rv != nil {
				panic("unexpected error before stream request")
			}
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
