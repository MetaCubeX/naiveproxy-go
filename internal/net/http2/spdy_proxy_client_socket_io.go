// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package http2

import (
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

// The stream may detach while its delegate still has buffered DATA.
type proxySocketIO struct {
	session *Session

	readMu, writeMu              sync.Mutex
	changed                      *sync.Cond
	readCount                    int
	readDone, writeDone, finDone func(int, error)
	readDeadline, writeDeadline  time.Time
}

func newProxySocketIO(session *Session) proxySocketIO {
	return proxySocketIO{session: session}
}

func (c *spdyProxyClientSocket) notifyWaiters() {
	if c.changed != nil {
		c.changed.Broadcast()
	}
}

// A Go caller can lose the stream after admission but before configuring
// its priority or submitting HEADERS. Check under Session.mu in both cases.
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
	c.session.mu.Lock()
	defer c.session.mu.Unlock()
	if err := c.checkStream(); err != nil {
		return err
	}
	c.spdyStream.setPriority(priority)
	return nil
}

func (c *spdyProxyClientSocket) SetDelegate(delegate spdy.StreamDelegate) {
	c.session.mu.Lock()
	c.headerDelegate = delegate
	c.session.mu.Unlock()
}

func (c *spdyProxyClientSocket) SendRequestHeaders(headers *common.HttpHeaderBlock, endStream bool) error {
	c.session.mu.Lock()
	defer c.session.mu.Unlock()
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
	c.session.mu.Lock()
	defer c.session.mu.Unlock()
	if !c.disconnected {
		c.disconnect()
		c.notifyWaiters()
	}
	return nil
}

func (c *spdyProxyClientSocket) IsClosed() bool {
	c.session.mu.Lock()
	defer c.session.mu.Unlock()
	return c.spdyStream == nil
}

func (c *spdyProxyClientSocket) IsOpen() bool {
	c.session.mu.Lock()
	defer c.session.mu.Unlock()
	return c.spdyStream != nil && c.spdyStream.isOpen()
}

func (c *spdyProxyClientSocket) ReadBufferEmpty() bool {
	c.session.mu.Lock()
	defer c.session.mu.Unlock()
	return c.readBufferQueue.IsEmpty()
}

// The delegate may synchronously read again, close the stream or destroy
// its tunnel. Complete the operation before entering the next callback.
func (c *spdyProxyClientSocket) runCompletion(done func(int, error), n int, err error) {
	c.session.mu.Unlock()
	done(n, err)
	c.session.mu.Lock()
}

func (c *spdyProxyClientSocket) ReadAsync(buf []byte, done func(int, error)) (int, error) {
	c.session.mu.Lock()
	defer c.session.mu.Unlock()
	n, err := c.read(buf)
	if err == base.ERR_IO_PENDING {
		c.readDone = done
	} else if n == 0 && err == nil {
		err = io.EOF
	}
	return n, err
}

func (c *spdyProxyClientSocket) WriteAsync(buf []byte, done func(int, error)) (int, error) {
	c.session.mu.Lock()
	defer c.session.mu.Unlock()
	p, err := c.write(buf)
	if p == nil {
		return 0, c.uploadError(err)
	}
	c.writeDone = done
	return 0, base.ERR_IO_PENDING
}

func (c *spdyProxyClientSocket) CloseWriteAsync(done func(int, error)) error {
	c.session.mu.Lock()
	defer c.session.mu.Unlock()
	st := c.spdyStream
	if c.finComplete || st != nil && st.isLocallyClosed() {
		return nil
	}
	if st == nil {
		return c.writeError()
	}
	c.finDone = done
	if st.pendingSendData == nil {
		st.sendData(nil, noMoreDataToSend)
	}
	return base.ERR_IO_PENDING
}

func (c *spdyProxyClientSocket) canCompleteRead(eof bool) bool {
	if expired(c.readDeadline) {
		return false
	}
	// CloseWrite can deliver FIN before the writer reacquires Session.mu.
	// Let OnClose deliver EOF after the FIN result so a relay disconnect
	// cannot cancel a successful FIN.
	st := c.spdyStream
	if eof && st != nil && st.pendingSendData != nil && st.pendingSendStatus == noMoreDataToSend && c.session.inFlightWriteStream == st {
		return false
	}
	return true
}

func (c *spdyProxyClientSocket) completeRead(n int) {
	c.readCallback = false
	c.readCount = n
	c.notifyWaiters()
	if done := c.readDone; done != nil {
		c.readDone = nil
		var err error
		if n == 0 {
			err = io.EOF
		}
		c.runCompletion(done, n, err)
	}
}

func (c *spdyProxyClientSocket) completeReadIfReady() {
	// Fast Open waits for header validation. Keep the first DATA callback's
	// length without consuming unverified bytes or waking blocked writes.
	c.readCallback = false
	c.readCount = c.readBufferQueue.TotalSize()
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

func expired(deadline time.Time) bool { return !deadline.IsZero() && !time.Now().Before(deadline) }
