// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package http3

import (
	"context"
	"net"
	"os"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

// Only wire tests need the blocking view of a single HTTP/3 stream.
func (c *quicProxyClientSocket) SendRequestHeadersAndWait(ctx context.Context, headers *common.HttpHeaderBlock, fin bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.WriteHeaders(headers, fin)
}

func (c *quicProxyClientSocket) ReadResponse(ctx context.Context) (*common.HttpHeaderBlock, error) {
	done := make(chan struct{})
	response, rv := c.ReadInitialHeaders(func(*common.HttpHeaderBlock, error) { close(done) })
	if rv != base.ERR_IO_PENDING {
		if rv != nil && ctx.Err() != nil {
			_ = c.Close()
		}
		return response, rv
	}
	select {
	case <-done:
		return c.ReadInitialHeaders(nil)
	case <-ctx.Done():
		_ = c.Close()
		return nil, ctx.Err()
	}
}

func (c *quicProxyClientSocket) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.CloseWriteAsync(nil)
}

func (c *quicProxyClientSocket) waitChannel() <-chan struct{} {
	if c.changed == nil {
		c.changed = make(chan struct{})
	}
	return c.changed
}

func (c *quicProxyClientSocket) Read(buffer []byte) (int, error) {
	return c.ReadWithPendingHeaders(buffer, nil)
}

// ReadWithPendingHeaders keeps a Fast Open body read distinct from the
// initial header callback. A peer RESET_STREAM alone leaves that callback
// pending, but a new ReadBody sees the closed read side immediately.
func (c *quicProxyClientSocket) ReadWithPendingHeaders(buffer []byte, waitForHeaders func() error) (int, error) {
	s := c.owner
	s.mu.Lock()
	pending := false
	if waitForHeaders != nil {
		pending = c.readHeadersPending
		if pending && c.stream != nil && c.stream.readSideReset() {
			defer s.mu.Unlock()
			return c.proxyRead(buffer)
		}
		s.mu.Unlock()
		if err := waitForHeaders(); err != nil {
			return 0, err
		}
		s.mu.Lock()
	}
	defer s.mu.Unlock()
	for {
		// A local CancelRead can finish an otherwise idle stream after
		// the last decoder callback (e.g. a GET with unread trailers).
		if st := c.stream; st != nil && st.readEOF && st.readSideReset() && (c.writeClosed || c.transport.WriteSideClosed()) {
			st.onClose()
		}
		var n int
		var err error
		switch {
		case !pending:
			n, err = c.proxyRead(buffer)
		case c.disconnected:
			return 0, net.ErrClosed
		case !c.isOpen():
			return c.onReadComplete(0, c.err)
		case c.readDeadlineExpired():
			return 0, os.ErrDeadlineExceeded
		default:
			n, err = c.onDataAvailable(buffer)
		}
		if err != base.ERR_IO_PENDING {
			return n, err
		}
		pending = true
		var reset <-chan struct{}
		if st := c.stream; st != nil && st.readEOF && !st.readSideReset() {
			// CancelRead after FIN can detach a stream with unread
			// trailers without another decoder callback.
			reset = st.readReset
		}
		changed, deadline := c.waitChannel(), c.readDeadline
		s.mu.Unlock()
		waitForRead(changed, reset, deadline)
		s.mu.Lock()
	}
}

func waitForRead(changed, reset <-chan struct{}, deadline time.Time) {
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		timeout = timer.C
	}
	select {
	case <-changed:
	case <-reset:
	case <-timeout:
	}
}

// WriteOrBufferBody emits one DATA frame for each non-empty application
// write. If the transport times out mid-frame, a retry must first finish
// the advertised payload before another DATA frame header can be sent.
func (c *quicProxyClientSocket) Write(data []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if len(data) == 0 || c.awaitingDrain || c.remaining != 0 {
		if err := c.writeError(nil); len(data) == 0 || err != nil {
			return 0, err
		}
	}
	// A deadline may have interrupted an earlier OnCanWrite. Drain its
	// buffered prefix before accepting further bytes.
	if c.awaitingDrain {
		if err := c.waitForWriteDrain(); err != nil {
			return 0, c.writeError(err)
		}
	}
	total := 0
	if c.remaining != 0 {
		n, err := c.continueDataFrame(data)
		total += n
		data = data[n:]
		if err == nil && len(data) == 0 {
			err = c.waitForWriteDrain()
		}
		if err != nil {
			return total, c.writeError(err)
		}
		if len(data) == 0 {
			return total, nil
		}
	}

	n, rv := c.proxyWrite(data)
	if rv == base.ERR_IO_PENDING {
		var err error
		if n < len(data) {
			_, err = c.continueDataFrame(data[n:])
		}
		if err == nil {
			err = c.waitForWriteDrain()
		}
		n, rv = c.onWriteComplete(err)
	}
	if rv != nil {
		return total + n, c.writeError(rv)
	}
	return total + n, nil
}

// Only continue the advertised DATA payload. Any additional bytes in a
// later Go Write start a new frame with their own length prefix.
func (c *quicProxyClientSocket) continueDataFrame(data []byte) (int, error) {
	if len(data) > c.remaining {
		data = data[:c.remaining]
	}
	n, err := c.transport.Write(data)
	c.remaining -= n
	if err != nil {
		c.awaitingDrain = true
	}
	return n, err
}

func (c *quicProxyClientSocket) waitForWriteDrain() error {
	err := c.transport.WaitForWriteDrain()
	c.awaitingDrain = err != nil
	return err
}

func (c *quicProxyClientSocket) SetDeadline(t time.Time) error { return c.setDeadline(t, true, true) }
func (c *quicProxyClientSocket) SetReadDeadline(t time.Time) error {
	return c.setDeadline(t, true, false)
}
func (c *quicProxyClientSocket) SetWriteDeadline(t time.Time) error {
	return c.setDeadline(t, false, true)
}

func (c *quicProxyClientSocket) setDeadline(t time.Time, read, write bool) error {
	s := c.owner
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	if read {
		c.readDeadline = t
		c.notify()
	}
	if write {
		return c.transport.SetWriteDeadline(t)
	}
	return nil
}
