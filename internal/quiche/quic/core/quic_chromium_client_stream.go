// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by BSD-style licenses in LICENSE and licenses/quiche.txt.
// Go translation of net/quic/quic_chromium_client_stream.cc,
// net/quic/quic_proxy_client_socket.cc, net/quic/quic_chromium_client_session.cc
// and quiche/quic/core/quic_stream_sequencer.cc
// in NaiveProxy v154.0.8037.49-5.

package core

// AttachProxyHandle keeps an outgoing HTTP/3 proxy request readable until
// Disconnect. QuicProxyClientSocket::Read uses Handle::ReadBody, which
// observes EOF without calling Handle::OnFinRead.
// Stream allocation and registration run on the same network sequence,
// before the next frame can reach this stream.
func (st *Stream) AttachProxyHandle(onDataAvailable func() error, onCanWrite func()) {
	if st.typ != bidirectional || !isOutgoingStreamID(st.id) {
		return
	}
	st.proxyHandle = true
	st.onDataAvailable = onDataAvailable
	st.handleCanWrite = onCanWrite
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
		return
	}
	st.closeReadSide()
}

// DetachHandle implements the handle side of
// QuicChromiumClientSession::OnHttp3GoAway. Stop write callbacks and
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
	st.handleCanWrite = nil
}

// QuicChromiumClientStream::OnCanWrite runs after QuicStream has returned.
// The packet pump resumes a suspended WriteBufferedData in the same place.
// Drop the session lock before the handle can write again or reset a stream.
func (st *Stream) onHandleCanWrite() {
	if st.hasBufferedData() || st.handleCanWrite == nil || st.writeErr != nil || st.session.err != nil {
		return
	}
	callback := st.handleCanWrite
	st.session.mu.Unlock()
	callback()
	st.session.mu.Lock()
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

// HasCleanFin takes one snapshot of the four fields checked by
// QuicChromiumClientStream::Handle::OnClose and HandleIOComplete.
func (st *Stream) HasCleanFin() bool {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	return st.streamError.ok() && st.connectionError == qNoError && st.finSent && st.finReceived
}
