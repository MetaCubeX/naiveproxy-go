// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by BSD-style licenses in LICENSE and licenses/quiche.txt.
// Go translation of net/quic/quic_chromium_client_stream.cc,
// net/quic/quic_proxy_client_socket.cc, net/quic/quic_chromium_client_session.cc
// and quiche/quic/core/quic_stream_sequencer.cc
// in NaiveProxy v154.0.8037.49-5.

package core

import (
	"os"
	"time"
)

// AttachProxyHandle keeps an outgoing HTTP/3 proxy request readable until
// Disconnect. QuicProxyClientSocket::Read uses Handle::ReadBody, which
// observes EOF without calling Handle::OnFinRead.
func (st *Stream) AttachProxyHandle(onDataAvailable func() error) bool {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	// A peer RESET_STREAM can precede handle attachment. In that case a
	// subsequent STOP_SENDING still needs to deliver the close callback.
	if st.typ == bidirectional && isOutgoingStreamID(st.id) && (!st.readSideClosed || st.rstReceived && !st.writeSideClosed) && s.err == nil {
		st.proxyHandle = true
		st.onDataAvailable = onDataAvailable
	}
	// The peer can send a frame between allocating an ID and attaching
	// its handle. The caller drains it under the HTTP/3 lock.
	return st.readErr != nil || st.sequencer.hasBytesToRead() || st.sequencer.isClosed()
}

// MaybeCloseStream notifies the decoder. MarkConsumed can make the final
// offset readable while PeekRegion is waiting for the body to drain.
func (st *Stream) onFinAvailable() {
	// HTTP/3 control and QPACK streams can inherit FIN from PendingStream.
	// Their decoders consume bytes without invoking OnFinRead.
	if st.isStatic {
		return
	}
	if st.proxyHandle {
		signalChannel(&st.readReady)
		return
	}
	st.closeReadSide()
}

// DetachHandle implements the handle side of
// QuicChromiumClientSession::OnHttp3GoAway. Notify waiting callers and
// reject new writes, leaving already queued bytes and acknowledgements
// with the transport. The HTTP/3 decoder remains attached to process
// a later QPACK insertion, trailers or RESET_STREAM.
func (st *Stream) DetachHandle(err error) {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	if st.handleErr != nil || err == nil {
		return
	}
	st.handleErr = err
	signalChannel(&st.readReady)
	st.notifyWriteReady()
}

// QuicChromiumClientStream::Handle has one outstanding write_callback_.
// Record its result on the connection sequence, before a later STOP_SENDING,
// GOAWAY or connection close can reach the waiting goroutine.
type writeCallbackState uint8

const (
	noWriteCallback writeCallbackState = iota
	writeCallbackPending
	writeCallbackOK
)

func (st *Stream) onHandleCanWrite() {
	if st.writeCallback != writeCallbackPending {
		return
	}
	st.writeCallback = writeCallbackOK
}

// TakeWriteCompletion checks for a synchronous completion without confusing
// discarded data on a closed stream with data consumed by the packet writer.
func (st *Stream) TakeWriteCompletion() bool {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	return st.takeWriteCompletion()
}

func (st *Stream) takeWriteCompletion() bool {
	if st.writeCallback != writeCallbackOK {
		return false
	}
	st.writeCallback = noWriteCallback
	return true
}

// STOP_SENDING closes the transport's write side. The Chromium proxy
// handle stays attached until OnClose, so an outstanding write callback
// must not turn this half-close into a failure of the response body.
func (st *Stream) proxyWriteStopped() bool {
	if !st.proxyHandle || !st.rstSent || st.readSideClosed || st.handleErr != nil || st.session.err != nil {
		return false
	}
	e, ok := st.writeErr.(*StreamError)
	return ok && e.Remote
}

// QuicChromiumClientStream::WriteStreamData completes when the transport
// has consumed the last buffered byte. It does not wait for an ACK.
func (st *Stream) writeDrainResult() (bool, error) {
	if st.takeWriteCompletion() {
		return true, nil
	}
	if err := st.writeError(); err != nil && (st.writeCallback != writeCallbackPending || !st.proxyWriteStopped()) {
		return true, err
	}
	if err := st.session.err; err != nil {
		return true, err
	}
	return !st.hasBufferedData(), nil
}

// OnWriteDrained takes a posting function. It runs under the transport
// lock and must enqueue the continuation without entering the stream.
func (st *Stream) OnWriteDrained(post func(error)) {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	st.postWriteComplete = post
	st.notifyWriteReady()
}

func (st *Stream) notifyWriteReady() {
	signalChannel(&st.writeReady)
	if post := st.postWriteComplete; post != nil {
		if ready, err := st.writeDrainResult(); ready {
			st.postWriteComplete = nil
			post(err)
		}
	}
}

// WaitForWriteDrain is the blocking net.Conn adapter.
func (st *Stream) WaitForWriteDrain() error {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if ready, err := st.writeDrainResult(); ready {
			return err
		}
		if expired(st.writeDeadline, time.Now()) {
			return os.ErrDeadlineExceeded
		}
		ch, deadline := waitChannel(&st.writeReady), st.writeDeadline
		s.mu.Unlock()
		waitForStream(ch, s.done, deadline)
		s.mu.Lock()
	}
}

// HasCleanFin takes one snapshot of the four fields checked by
// QuicChromiumClientStream::Handle::OnClose and HandleIOComplete.
func (st *Stream) HasCleanFin() bool {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	return st.streamError.ok() && st.connectionError == qNoError && st.finSent && st.finReceived
}
