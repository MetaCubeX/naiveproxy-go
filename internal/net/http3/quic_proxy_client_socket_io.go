// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package http3

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	qh "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/http"
)

// The transport remains valid after Handle::OnError detaches
// the live HTTP/3 stream.
type proxySocketIO struct {
	transport     *core.Stream
	changed       chan struct{}
	readDeadline  time.Time
	writeMu       sync.Mutex
	remaining     int
	writeClosed   bool
	awaitingDrain bool

	readBuf             []byte
	readDone, writeDone func(int, error)
	writeTail           []byte
}

func (c *quicProxyClientSocket) notify() {
	if c.changed != nil {
		close(c.changed)
		c.changed = nil
	}
	if c.readDone == nil {
		return
	}
	n, err := 0, c.err
	if c.isOpen() {
		n, err = c.onDataAvailable(c.readBuf)
		if err == base.ERR_IO_PENDING {
			return
		}
	}
	done := c.readDone
	c.readBuf, c.readDone = nil, nil
	n, err = c.onReadComplete(n, err)
	c.owner.mu.Unlock()
	done(n, err)
	c.owner.mu.Lock()
}

var _ base.AsyncStream = (*quicProxyClientSocket)(nil)

func (c *quicProxyClientSocket) ReadAsync(buf []byte, done func(int, error)) (int, error) {
	c.owner.mu.Lock()
	defer c.owner.mu.Unlock()
	n, err := c.proxyRead(buf)
	if err == base.ERR_IO_PENDING {
		c.readBuf, c.readDone = buf, done
	}
	return n, err
}

func (c *quicProxyClientSocket) WriteAsync(buf []byte, done func(int, error)) (int, error) {
	if len(buf) == 0 {
		return 0, c.writeError(nil)
	}
	n, err := c.proxyWrite(buf)
	if err != base.ERR_IO_PENDING {
		return n, err
	}
	c.writeDone, c.writeTail = done, buf[n:]
	c.transport.OnWriteDrained(c.postWriteComplete)
	return 0, base.ERR_IO_PENDING
}

func (c *quicProxyClientSocket) postWriteComplete(err error) {
	c.owner.runner.PostTask(func() {
		if c.writeDone == nil {
			return
		}
		// Continue an oversized DATA frame without a second header.
		if err == nil && len(c.writeTail) > 0 {
			var n int
			n, err = c.transport.WriteOrBufferBody(nil, c.writeTail, false)
			c.writeTail = c.writeTail[n:]
			c.remaining -= n
			if err == nil {
				c.transport.OnWriteDrained(c.postWriteComplete)
				return
			}
		}
		done := c.writeDone
		c.writeDone, c.writeTail = nil, nil
		if err != nil {
			err = c.writeError(err)
		}
		done(c.onWriteComplete(err))
	})
}

func (c *quicProxyClientSocket) readDeadlineExpired() bool {
	return !c.readDeadline.IsZero() && !time.Now().Before(c.readDeadline)
}

func (c *quicProxyClientSocket) Close() error {
	c.owner.mu.Lock()
	if !c.disconnected {
		c.readBuf, c.readDone, c.writeDone, c.writeTail = nil, nil, nil, nil
		c.headersReceived = nil
		c.disconnect()
	}
	c.owner.finishCallbacks()
	return nil
}

func (c *quicProxyClientSocket) writeError(err error) error {
	s := c.owner
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	if c.writeClosed {
		return net.ErrClosed
	}
	if s.err != nil {
		return s.err
	}
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		return protocolError(err)
	}
	return err
}

func (c *quicProxyClientSocket) CloseWriteAsync(func(int, error)) error {
	s := c.owner
	s.mu.Lock()
	if c.writeClosed {
		s.mu.Unlock()
		return nil
	}
	if c.err != nil {
		err := c.err
		s.mu.Unlock()
		return err
	}
	if c.remaining > 0 {
		c.reset(io.ErrUnexpectedEOF, qh.StreamRequestIncomplete)
		s.finishCallbacks()
		return io.ErrUnexpectedEOF
	}
	defer s.mu.Unlock()
	if err := c.transport.CloseWrite(); err != nil {
		return protocolError(err)
	}
	c.writeClosed = true
	if st := c.stream; st != nil && st.readEOF && st.readSideReset() {
		st.onClose()
	}
	return nil
}

func (c *quicProxyClientSocket) RemoteAddr() net.Addr { return c.transport.RemoteAddr() }
func (c *quicProxyClientSocket) LocalAddr() net.Addr  { return c.transport.LocalAddr() }
