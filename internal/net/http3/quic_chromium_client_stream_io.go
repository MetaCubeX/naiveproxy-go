// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_stream.cc in NaiveProxy v154.0.8037.49-5.

package http3

import (
	"context"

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

func (c *quicProxyClientSocket) SendRequestHeaders(ctx context.Context, headers *common.HttpHeaderBlock, endStream bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s := c.owner
	s.mu.Lock()
	if err := c.streamHandle.writeHeaders(headers, endStream); err != nil {
		s.finishCallbacks()
		return err
	}
	onQueued := c.onQueued
	c.onQueued = nil
	s.mu.Unlock()
	if onQueued != nil {
		onQueued()
	}
	return nil
}

// ReadInitialHeaders starts the proxy's single header read. The caller
// may check the result again after returning from the packet loop. Only
// the original callback can finish a pending read, even after OnError.
func (c *quicProxyClientSocket) ReadInitialHeaders() (*common.HttpHeaderBlock, error) {
	c.owner.mu.Lock()
	defer c.owner.mu.Unlock()
	if c.response != nil || c.responseErr != nil {
		return c.response, c.responseErr
	}
	if c.readHeadersPending {
		return nil, base.ERR_IO_PENDING
	}
	response, rv := c.readInitialHeaders()
	if rv != base.ERR_IO_PENDING {
		c.completeReadHeaders(response, rv)
	}
	return response, rv
}

func (st *streamHandle) completeReadHeaders(response *common.HttpHeaderBlock, err error) {
	st.readHeadersPending = false
	st.response, st.responseErr = response, err
	close(st.responseReady)
}

func (c *quicProxyClientSocket) ReadResponse(ctx context.Context) (*common.HttpHeaderBlock, error) {
	if response, rv := c.ReadInitialHeaders(); rv != base.ERR_IO_PENDING {
		return response, rv
	}
	select {
	case <-c.responseReady:
		// Rejoin the network sequence after the callback returns.
		return c.ReadInitialHeaders()
	case <-ctx.Done():
		_ = c.Close()
		return nil, ctx.Err()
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
	s.posting = true
	st.processRead()
	s.posting = false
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
