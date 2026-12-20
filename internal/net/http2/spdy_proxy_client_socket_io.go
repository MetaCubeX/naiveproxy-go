// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package http2

import (
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

func (c *spdyProxyClientSocket) checkStream() error {
	if c.spdyStream != nil {
		return nil
	}
	if c.err != nil {
		return c.err
	}
	return base.ERR_CONNECTION_CLOSED
}

func (c *spdyProxyClientSocket) SetPriority(priority spdy.Priority) error {
	if !priority.Valid() {
		return base.ERR_INVALID_ARGUMENT
	}
	if err := c.checkStream(); err != nil {
		return err
	}
	c.spdyStream.setPriority(priority)
	return nil
}

func (c *spdyProxyClientSocket) SetDelegate(delegate spdy.StreamDelegate) {
	c.headerDelegate = delegate
}

func (c *spdyProxyClientSocket) SendRequestHeaders(headers *common.HttpHeaderBlock, endStream bool) error {
	if err := c.checkStream(); err != nil {
		return err
	}
	status := moreDataToSend
	if endStream {
		status = noMoreDataToSend
	}
	return c.spdyStream.sendRequestHeaders(headers, status)
}

func (c *spdyProxyClientSocket) Close() error {
	if !c.disconnected {
		c.disconnect()
	}
	return nil
}

func (c *spdyProxyClientSocket) IsClosed() bool {
	return c.spdyStream == nil
}

func (c *spdyProxyClientSocket) IsOpen() bool {
	return c.spdyStream != nil && c.spdyStream.isOpen()
}

func (c *spdyProxyClientSocket) ReadBufferEmpty() bool {
	return c.readBufferQueue.IsEmpty()
}

func (c *spdyProxyClientSocket) CloseWriteAsync(done func(int, error)) error {
	st := c.spdyStream
	if c.finComplete || st != nil && st.isLocallyClosed() {
		return nil
	}
	if st == nil {
		return c.writeError()
	}
	c.finCallback = done
	c.maybeSendEndStream()
	return base.ERR_IO_PENDING
}

func (c *spdyProxyClientSocket) finInFlight() bool {
	st := c.spdyStream
	return st != nil && st.pendingSendData != nil && st.pendingSendStatus == noMoreDataToSend && c.session.inFlightWriteStream == st
}

// ErrResponseComplete marks a failed upload whose response can still be read.
var ErrResponseComplete = errors.New("http2: response complete")

func (c *spdyProxyClientSocket) uploadError(err error) error {
	// The automatic FIN may still be in flight, or OnClose may already
	// have detached the stream. In both cases the socket retains the DATA.
	if err != nil && !c.disconnected && c.err == nil && c.response != nil &&
		(c.endStreamState == endStreamSent || c.spdyStream == nil) {
		return fmt.Errorf("%w: %w", err, ErrResponseComplete)
	}
	return err
}

func (c *spdyProxyClientSocket) LocalAddr() net.Addr { return c.session.conn.LocalAddr() }

func (c *spdyProxyClientSocket) RemoteAddr() net.Addr { return c.session.conn.RemoteAddr() }

func (c *spdyProxyClientSocket) writeError() error {
	if c.disconnected {
		return net.ErrClosed
	}
	if c.err != nil {
		return c.err
	}
	return io.ErrClosedPipe
}
