// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_stream.cc in NaiveProxy v154.0.8037.49-5.

package http3

import (
	"net"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	qh "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/http"
)

func (h *streamHandle) LocalAddr() net.Addr  { return h.transport.LocalAddr() }
func (h *streamHandle) RemoteAddr() net.Addr { return h.transport.RemoteAddr() }

func (h *streamHandle) SetPriority(priority spdy.Priority) error {
	if !priority.Valid() {
		return base.ERR_INVALID_ARGUMENT
	}
	if h.stream != nil {
		defer h.stream.session.finishCallbacks()
	}
	return h.setPriority(core.HttpStreamPriority{Urgency: int32(priority.QuicPriority()), Incremental: spdy.DefaultPriorityIncremental})
}

// A refused Fast Open read returns its borrowed buffer to the relay.
// The owner can disconnect from the read callback, leaving writes intact
// until then.
func (h *streamHandle) CancelReadBody() {
	h.readBodyCallback, h.readBodyBuffer = nil, nil
}

// Disconnect drops callbacks even when OnError has already posted a task.
func (h *streamHandle) Close() error {
	h.readHeadersCallback = nil
	h.CancelReadBody()
	h.writeCallback = nil
	if st := h.stream; st != nil {
		defer st.session.finishCallbacks()
		h.reset(net.ErrClosed, qh.StreamCancelled)
	}
	return nil
}

func (h *streamHandle) CloseWrite() error {
	st := h.stream
	if st == nil {
		return h.err
	}
	if st.writeClosed {
		return nil
	}
	if err := st.raw.CloseWrite(); err != nil {
		return protocolError(err)
	}
	st.writeClosed = true
	if st.readEOF && st.raw.ReadState().Reset {
		st.onClose()
	}
	return nil
}

// QPACK can resume the stream from within its encoder-stream callback.
// OnHeadersDecoded already ran OnDataAvailable on this sequence.
func (st *Stream) OnHeadersUnblocked(err error) {
	st.handleReadResult(err)
}

func (st *Stream) onTransportDataAvailable() error {
	s := st.session
	if s.err != nil {
		return s.err
	}
	if st.streamClosed {
		return nil
	}
	st.processRead()
	return s.receiveStreamError()
}
