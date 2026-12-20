// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package http2

import (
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

// The CONNECT job and response processing live in net/http. This delegate
// bridges its SendRequestHeaders and ReadResponse calls to the stream callbacks.
// A Go caller can have one pending Read and one pending Write concurrently.
type spdyProxyClientSocket struct {
	spdyStream      *Stream
	disconnected    bool
	headersSent     bool
	finComplete     bool // CloseWrite retains its result after OnClose.
	readCallback    bool
	writeCallback   *pendingSend
	response        *common.HttpHeaderBlock
	readBufferQueue spdy.ReadQueue
	userBuffer      []byte
	endStreamState  endStreamState

	err error
	proxySocketIO
}

var _ spdy.ClientStream = (*Stream)(nil)

func (c *spdyProxyClientSocket) init(stream *Stream) {
	c.spdyStream = stream
	c.proxySocketIO = newProxySocketIO(stream.session)
	stream.setDelegate(c)
}

func (c *spdyProxyClientSocket) disconnect() {
	c.readBufferQueue.Clear()
	c.userBuffer = nil
	c.readCallback = false
	c.writeCallback = nil
	c.disconnected = true
	if c.spdyStream != nil {
		c.spdyStream.cancel(base.ERR_ABORTED)
	}
}

func (c *spdyProxyClientSocket) read(buf []byte) (int, error) {
	rv, err := c.readIfReady(buf)
	if err == base.ERR_IO_PENDING {
		c.userBuffer = buf
		c.readCount = int(base.ERR_IO_PENDING)
	}
	return rv, err
}

func (c *spdyProxyClientSocket) readIfReady(buf []byte) (int, error) {
	if c.disconnected {
		return 0, base.ERR_SOCKET_NOT_CONNECTED
	}
	if c.spdyStream == nil && c.readBufferQueue.IsEmpty() {
		return 0, nil
	}
	result := c.populateUserReadBuffer(buf)
	if result == 0 {
		c.readCallback = true
		return 0, base.ERR_IO_PENDING
	}
	return result, nil
}

func (c *spdyProxyClientSocket) cancelReadIfReady() {
	c.readCallback = false
}

func (c *spdyProxyClientSocket) populateUserReadBuffer(data []byte) int {
	return c.readBufferQueue.Dequeue(data)
}

func (c *spdyProxyClientSocket) write(buf []byte) (*pendingSend, error) {
	if !c.headersSent || c.disconnected || c.spdyStream == nil || c.err != nil {
		return nil, base.ERR_SOCKET_NOT_CONNECTED
	}
	if c.endStreamState == endStreamSent {
		return nil, base.ERR_CONNECTION_CLOSED
	}
	if c.spdyStream.isLocallyClosed() {
		return nil, c.writeError()
	}
	if len(buf) == 0 {
		return nil, nil
	}
	c.writeCallback = c.spdyStream.sendData(buf, moreDataToSend)
	return c.writeCallback, nil
}

func (c *spdyProxyClientSocket) runWriteCallback() {
	// OnDataSent posts this completion after SpdyStream releases its
	// DATA buffer. OnClose can consume the callback in the meantime.
	if c.writeCallback != nil {
		c.writeCallback = nil
	} else if c.spdyStream == nil {
		return
	}
	// A timed-out Go write can still have a DATA frame in flight.
	// Wake the next writer once that frame has left the stream.
	c.changed.Broadcast()
	if c.endStreamState == endStreamReceived && c.spdyStream != nil {
		c.session.postTask(c.maybeSendEndStream)
	}
}

func (c *spdyProxyClientSocket) onHeadersSent() {
	c.headersSent = true
	close(c.requestWritten)
	if c.endStreamState == endStreamReceived {
		c.maybeSendEndStream()
	}
}

func (c *spdyProxyClientSocket) onHeadersReceived(responseHeaders *common.HttpHeaderBlock) {
	c.response = responseHeaders
	close(c.responseReady)
}

func (c *spdyProxyClientSocket) onDataReceived(buffer *spdy.Buffer) {
	if buffer != nil {
		c.readBufferQueue.Enqueue(buffer)
	} else if c.endStreamState == endStreamNone {
		c.endStreamState = endStreamReceived
		// OnClose already detached the stream. A posted task would have
		// no active stream on which to send an END_STREAM.
		if c.spdyStream != nil {
			c.session.postTask(c.maybeSendEndStream)
		}
	}
	if c.readCallback && c.canCompleteRead(buffer == nil) {
		if c.userBuffer != nil {
			rv := c.populateUserReadBuffer(c.userBuffer)
			c.userBuffer = nil
			c.completeRead(rv)
		} else {
			c.completeReadIfReady()
		}
	}
}

func (c *spdyProxyClientSocket) onDataSent() {
	if c.endStreamState == endStreamSent {
		return
	}
	// Let the stream's completion chain unwind before RunWriteCallback.
	// The completed count remains on the writer's DrainableIOBuffer.
	c.session.postTask(c.runWriteCallback)
}

// SpdyProxyClientSocket::OnTrailers only emits a diagnostic.
func (*spdyProxyClientSocket) onTrailers(*common.HttpHeaderBlock) {}

func (c *spdyProxyClientSocket) onClose(status error) {
	c.finComplete = c.spdyStream.pendingSendStatus == noMoreDataToSend && status == nil
	c.spdyStream = nil
	c.err = status
	writeCallback := c.writeCallback
	c.writeCallback = nil
	if !c.headersSent {
		close(c.requestWritten)
	}
	if c.response == nil {
		close(c.responseReady)
	}
	// Fast Open can already have a pending read before HEADERS. The
	// header waiter keeps the stream error, the read receives EOF.
	if c.readCallback {
		c.onDataReceived(nil)
	}
	// OnClose runs a pending write callback with ERR_CONNECTION_CLOSED
	// even when the response header callback receives a different status.
	if writeCallback != nil {
		writeCallback.callbackError = base.ERR_CONNECTION_CLOSED
	}
	c.onQueued = nil
	c.userBuffer = nil
	c.changed.Broadcast()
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
