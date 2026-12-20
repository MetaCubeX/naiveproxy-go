// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package http3

import (
	"io"
	"net"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	qh "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/http"
)

// The CONNECT state machine lives in net/http. This part of the socket
// owns the stream handle and the outstanding reads and writes. Only the
// handle can access the live HTTP/3 stream.
type quicProxyClientSocket struct {
	streamHandle
	disconnected bool
	writeBufLen  int

	proxySocketIO
}

func (c *quicProxyClientSocket) disconnect() {
	c.disconnected = true
	// QuicProxyClientSocket::Disconnect calls Handle::Reset even if
	// ReadBody just returned EOF. A peer reset and a closed write side
	// detach the handle, whereas an ordinary FIN leaves it open.
	if st := c.stream; st != nil && st.readEOF && c.writeClosed && st.readSideReset() {
		st.onClose()
	} else {
		c.reset(net.ErrClosed, qh.StreamCancelled)
	}
}

// QuicProxyClientSocket::Read and OnReadComplete both report EOF once
// an established handle detaches. DoReadReply sees errors before that.
func (c *quicProxyClientSocket) proxyRead(buf []byte) (int, error) {
	if c.disconnected {
		return 0, net.ErrClosed
	}
	if !c.isOpen() {
		return 0, io.EOF
	}
	return c.readBody(buf)
}

// A pending read receives the handle's error on close. The established
// proxy socket reports EOF to its caller once the handle detaches.
func (c *quicProxyClientSocket) onReadComplete(n int, rv error) (int, error) {
	if !c.isOpen() {
		return 0, io.EOF
	}
	return n, rv
}

// The HTTP job hands out the socket only in STATE_CONNECT_COMPLETE.
// writeMu serializes the outstanding write and its completion.
func (c *quicProxyClientSocket) proxyWrite(data []byte) (int, error) {
	c.owner.mu.Lock()
	defer c.owner.mu.Unlock()
	if c.disconnected || c.writeClosed {
		return 0, net.ErrClosed
	}
	n, rv := c.writeStreamData(data, false)
	if rv == nil {
		return len(data), nil
	}
	if rv == base.ERR_IO_PENDING {
		c.writeBufLen = len(data)
		c.remaining = len(data) - n
	}
	return n, rv
}

func (c *quicProxyClientSocket) onWriteComplete(rv error) (int, error) {
	// The Go result also reports bytes accepted before a deadline.
	written := c.writeBufLen - c.remaining
	if rv == nil {
		written = c.writeBufLen
	}
	c.writeBufLen = 0
	return written, rv
}
