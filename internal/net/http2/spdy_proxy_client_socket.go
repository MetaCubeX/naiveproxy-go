// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package http2

import (
	"io"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

type endStreamState uint8

const (
	endStreamNone endStreamState = iota
	endStreamReceived
	endStreamSent
)

// The CONNECT state machine in net/http receives the header callbacks.
// DATA and END_STREAM stay with this delegate after the stream detaches.
type spdyProxyClientSocket struct {
	session         *Session
	spdyStream      *Stream
	headerDelegate  spdy.StreamDelegate
	disconnected    bool
	headersSent     bool
	response        *common.HttpHeaderBlock
	readBufferQueue spdy.ReadQueue
	userBuffer      []byte
	readCallback    func(int, error)
	writeCallback   func(int, error)
	writeBufferLen  int
	endStreamState  endStreamState

	// The Go relay can also initiate a half-close.
	finCallback func(int, error)
	finComplete bool
	err         error
}

var _ spdy.ClientStream = (*Stream)(nil)

func (c *spdyProxyClientSocket) init(stream *Stream) {
	c.session = stream.session
	c.spdyStream = stream
	stream.setDelegate(c)
}

func (c *spdyProxyClientSocket) disconnect() {
	c.readBufferQueue.Clear()
	c.userBuffer = nil
	c.readCallback = nil
	c.writeBufferLen = 0
	c.writeCallback = nil
	c.finCallback = nil
	c.headerDelegate = nil
	c.disconnected = true
	if c.spdyStream != nil {
		c.spdyStream.cancel(base.ERR_ABORTED)
	}
}

func (c *spdyProxyClientSocket) ReadAsync(buf []byte, callback func(int, error)) (int, error) {
	n, rv := c.readIfReady(buf, callback)
	if rv == base.ERR_IO_PENDING {
		c.userBuffer = buf
	}
	return n, rv
}

func (c *spdyProxyClientSocket) readIfReady(buf []byte, callback func(int, error)) (int, error) {
	if c.disconnected {
		return 0, base.ERR_SOCKET_NOT_CONNECTED
	}
	if c.spdyStream == nil && c.readBufferQueue.IsEmpty() {
		return 0, io.EOF
	}
	// A reply may already be buffered when OnHeadersSent reenters Read
	// through Fast Open. Deliver its headers before exposing any DATA.
	var result int
	if c.headersSent || c.spdyStream == nil {
		result = c.populateUserReadBuffer(buf)
		// A consume callback may tear down the session and disconnect us.
		if c.disconnected {
			return 0, base.ERR_CONNECTION_CLOSED
		}
	}
	if result == 0 {
		c.readCallback = callback
		return 0, base.ERR_IO_PENDING
	}
	return result, nil
}

func (c *spdyProxyClientSocket) cancelReadIfReady() {
	c.readCallback = nil
}

func (c *spdyProxyClientSocket) populateUserReadBuffer(data []byte) int {
	return c.readBufferQueue.Dequeue(data)
}

func (c *spdyProxyClientSocket) WriteAsync(buf []byte, callback func(int, error)) (int, error) {
	if c.disconnected || c.spdyStream == nil || c.spdyStream.ioState == stateIdle {
		return 0, c.uploadError(base.ERR_SOCKET_NOT_CONNECTED)
	}
	if c.endStreamState == endStreamSent {
		return 0, c.uploadError(base.ERR_CONNECTION_CLOSED)
	}
	if c.spdyStream.isLocallyClosed() {
		return 0, c.writeError()
	}
	if len(buf) == 0 {
		return 0, nil
	}
	c.spdyStream.sendData(buf, moreDataToSend)
	c.writeCallback = callback
	c.writeBufferLen = len(buf)
	return 0, base.ERR_IO_PENDING
}

func (c *spdyProxyClientSocket) runWriteCallback(result int) {
	// OnClose can consume the callback before the posted task runs.
	if callback := c.writeCallback; callback != nil {
		c.writeCallback = nil
		c.writeBufferLen = 0
		callback(result, nil)
	}
	if c.disconnected || c.spdyStream == nil {
		return
	}
	if c.endStreamState == endStreamReceived || c.finCallback != nil {
		c.session.runner.PostTask(c.maybeSendEndStream)
	}
}

func (c *spdyProxyClientSocket) onHeadersSent() {
	// A blocking host write can finish after its reply was read. Deliver
	// callbacks in wire order, unless OnHeadersSent closed the socket.
	if d := c.headerDelegate; d != nil {
		d.OnHeadersSent()
		if c.disconnected || c.spdyStream == nil {
			return
		}
	}
	c.headersSent = true
	if c.response != nil && c.headerDelegate != nil {
		c.headerDelegate.OnHeadersReceived(c.response)
		if !c.readBufferQueue.IsEmpty() || c.endStreamState == endStreamReceived {
			c.completeRead()
		}
	}
	if c.endStreamState == endStreamReceived || c.finCallback != nil {
		c.maybeSendEndStream()
	}
}

func (c *spdyProxyClientSocket) onHeadersReceived(responseHeaders *common.HttpHeaderBlock) {
	c.response = responseHeaders
	if d := c.headerDelegate; d != nil && c.headersSent {
		d.OnHeadersReceived(responseHeaders)
	}
}

func (c *spdyProxyClientSocket) onDataReceived(buffer *spdy.Buffer) {
	if buffer != nil {
		c.readBufferQueue.Enqueue(buffer)
	} else if c.endStreamState == endStreamNone {
		c.endStreamState = endStreamReceived
		if c.spdyStream != nil {
			c.session.runner.PostTask(c.maybeSendEndStream)
		}
	}
	c.completeRead()
}

func (c *spdyProxyClientSocket) completeRead() {
	if callback := c.readCallback; callback != nil {
		// Let OnClose report a FIN already in flight before delivering
		// EOF to a relay that may immediately disconnect the socket.
		if c.readBufferQueue.IsEmpty() && c.finInFlight() {
			return
		}
		c.readCallback = nil
		if c.userBuffer != nil {
			n := c.populateUserReadBuffer(c.userBuffer)
			if c.disconnected {
				return
			}
			c.userBuffer = nil
			if n == 0 {
				callback(0, io.EOF)
			} else {
				callback(n, nil)
			}
		} else {
			callback(0, nil)
		}
	}
}

// OnIOComplete in the CONNECT state machine invokes only the pending read
// when a Fast Open response fails. Its callback can disconnect the socket.
func (c *spdyProxyClientSocket) FailPendingRead(err error) {
	if callback := c.readCallback; callback != nil {
		c.readCallback = nil
		c.userBuffer = nil
		callback(0, err)
	}
}

func (c *spdyProxyClientSocket) onDataSent() {
	if c.endStreamState == endStreamSent {
		c.finComplete = true
		if callback := c.finCallback; callback != nil {
			c.finCallback = nil
			callback(0, nil)
		}
		return
	}
	// A host write can return the last payload byte together with an
	// error. Keep the byte count for OnClose until the task runs.
	rv := c.writeBufferLen
	// Unwind SpdyStream's write callback chain before resuming the relay.
	c.session.runner.PostTask(func() { c.runWriteCallback(rv) })
}

// SpdyProxyClientSocket::OnTrailers only emits a diagnostic.
func (*spdyProxyClientSocket) onTrailers(*common.HttpHeaderBlock) {}

func (c *spdyProxyClientSocket) onClose(status error) {
	st := c.spdyStream
	c.spdyStream = nil
	c.err = status
	writeCallback := c.writeCallback
	c.writeCallback = nil
	written := c.writeBufferLen
	if st.pendingSendData != nil {
		written = st.pendingSendData.BytesConsumed()
	}
	c.writeBufferLen = 0

	if d := c.headerDelegate; d != nil {
		c.headerDelegate = nil
		if status == nil {
			status = base.ERR_CONNECTION_CLOSED
		}
		d.OnClose(status)
	}
	// Report a failed local FIN before a pending EOF can close the relay.
	if callback := c.finCallback; callback != nil {
		c.finCallback = nil
		callback(0, c.writeError())
	}
	if c.readCallback != nil {
		c.onDataReceived(nil)
	}
	if !c.disconnected && writeCallback != nil {
		writeCallback(written, c.uploadError(base.ERR_CONNECTION_CLOSED))
	}
}

func (c *spdyProxyClientSocket) maybeSendEndStream() {
	if c.endStreamState == endStreamSent {
		return
	}
	if c.spdyStream == nil {
		return
	}
	if c.spdyStream.isLocallyClosed() || !c.headersSent {
		return
	}
	if c.writeCallback != nil || c.spdyStream.pendingSendData != nil {
		return
	}
	c.spdyStream.sendData(nil, noMoreDataToSend)
	c.endStreamState = endStreamSent
}
