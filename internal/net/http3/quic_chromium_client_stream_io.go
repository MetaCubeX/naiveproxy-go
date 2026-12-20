// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_stream.cc in NaiveProxy v154.0.8037.49-5.

package http3

import (
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
)

// The proxy holds one stream handle. Its lifetime ends when OnError or
// OnClose detaches it, independently of stream and session read callbacks.
func (c *quicProxyClientSocket) IsOpen() bool {
	c.owner.mu.Lock()
	defer c.owner.mu.Unlock()
	return c.isOpen()
}

func (c *quicProxyClientSocket) HasBytesToRead() bool {
	c.owner.mu.Lock()
	defer c.owner.mu.Unlock()
	return c.hasBytesToRead()
}

func (c *quicProxyClientSocket) SetPriority(priority spdy.Priority) error {
	if !priority.Valid() {
		return base.ERR_INVALID_ARGUMENT
	}
	s := c.owner
	s.mu.Lock()
	defer s.finishCallbacks()
	return c.setPriority(core.HttpStreamPriority{Urgency: int32(priority.QuicPriority()), Incremental: spdy.DefaultPriorityIncremental})
}

func (c *quicProxyClientSocket) WriteHeaders(headers *common.HttpHeaderBlock, endStream bool) error {
	s := c.owner
	s.mu.Lock()
	defer s.finishCallbacks()
	return c.streamHandle.writeHeaders(headers, endStream)
}

// The owner remains valid after Handle::OnError detaches the live stream.
func (h *streamHandle) ReadInitialHeaders(done spdy.HeadersCallback) (*common.HttpHeaderBlock, error) {
	h.owner.mu.Lock()
	defer h.owner.mu.Unlock()
	if h.response != nil || h.responseErr != nil {
		return h.response, h.responseErr
	}
	if h.readHeadersPending {
		if h.headersReceived == nil {
			h.headersReceived = done
		}
		return nil, base.ERR_IO_PENDING
	}
	headers, rv := h.readInitialHeaders()
	if rv == base.ERR_IO_PENDING {
		h.headersReceived = done
	} else {
		h.response, h.responseErr = headers, rv
	}
	return headers, rv
}

func (h *streamHandle) completeReadHeaders(response *common.HttpHeaderBlock, err error) {
	h.readHeadersPending = false
	h.response, h.responseErr = response, err
	if done := h.headersReceived; done != nil {
		h.headersReceived = nil
		h.owner.mu.Unlock()
		done(response, err)
		h.owner.mu.Lock()
	}
}

// The packet loop can assign the stream ID before the HTTP/3 caller
// takes the session lock. Reconcile GOAWAY before delivering early data.
func (st *Stream) attachProxyHandle() {
	st.readReset = st.raw.ReadReset()
	ready := st.raw.AttachProxyHandle(st.onTransportDataAvailable)
	if st.session.h3.GoAwayReceived {
		st.onHTTP3GoAway(st.session.h3.LastReceivedGoAwayID)
	}
	if ready {
		st.processRead()
	}
}

// QPACK can resume the stream from within its encoder-stream callback.
// OnHeadersDecoded already ran OnDataAvailable under the session lock.
func (st *Stream) OnHeadersUnblocked(err error) {
	st.handleReadResult(err)
}

func (st *Stream) onTransportDataAvailable() error {
	s := st.session
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	if st.streamClosed {
		return nil
	}
	st.processRead()
	return s.receiveStreamError()
}

func (st *Stream) readSideReset() bool {
	select {
	case <-st.readReset:
		return true
	default:
		return false
	}
}
