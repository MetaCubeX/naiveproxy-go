// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package http2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

// Session.mu serializes stream callbacks. The two operation locks let a
// Go reader and writer wait independently for their respective completions.
type proxySocketIO struct {
	// Read, CloseWrite and deadlines still use Session.mu after OnClose.
	session *Session

	onQueued                      func()
	requestWritten, responseReady chan struct{}

	readMu, writeMu             sync.Mutex
	changed                     *sync.Cond
	readCount                   int
	readDeadline, writeDeadline time.Time
}

func newProxySocketIO(session *Session) proxySocketIO {
	return proxySocketIO{
		session:        session,
		requestWritten: make(chan struct{}),
		responseReady:  make(chan struct{}),
		changed:        sync.NewCond(&session.mu),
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

func (c *spdyProxyClientSocket) SendRequestHeaders(ctx context.Context, headers *common.HttpHeaderBlock, endStream bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s := c.session
	s.mu.Lock()
	if err := c.checkStream(); err != nil {
		s.mu.Unlock()
		return err
	}
	status := moreDataToSend
	if endStream {
		status = noMoreDataToSend
	}
	rv := c.spdyStream.sendRequestHeaders(headers, status)
	onQueued := c.onQueued
	c.onQueued = nil
	s.mu.Unlock()
	if onQueued != nil {
		onQueued()
	}
	if rv != base.ERR_IO_PENDING {
		return rv
	}
	select {
	case <-c.requestWritten:
		s.mu.Lock()
		sent, err := c.headersSent, c.err
		s.mu.Unlock()
		if sent {
			return nil
		}
		if err == nil {
			err = base.ERR_CONNECTION_CLOSED
		}
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *spdyProxyClientSocket) ReadResponse(ctx context.Context) (*common.HttpHeaderBlock, error) {
	select {
	case <-c.responseReady:
		c.session.mu.Lock()
		defer c.session.mu.Unlock()
		if c.response != nil {
			return c.response, nil
		}
		if c.err != nil {
			return nil, c.err
		}
		return nil, base.ERR_CONNECTION_CLOSED
	case <-ctx.Done():
		c.Close()
		return nil, ctx.Err()
	}
}

func (c *spdyProxyClientSocket) Close() error {
	c.session.mu.Lock()
	defer c.session.mu.Unlock()
	if !c.disconnected {
		c.disconnect()
		c.changed.Broadcast()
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

func (c *spdyProxyClientSocket) Read(buf []byte) (int, error) {
	return c.ReadWithPendingHeaders(buf, nil)
}

// ReadWithPendingHeaders starts a Fast Open read before the CONNECT reply.
// A DATA callback can complete the read during header processing. Keep
// the bytes queued until the proxy delegate accepts the response.
func (c *spdyProxyClientSocket) ReadWithPendingHeaders(buf []byte, waitForHeaders func() error) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.session.mu.Lock()
	if waitForHeaders != nil {
		c.readCount = c.readBufferQueue.TotalSize()
		if c.readCount == 0 {
			// The queue is empty under Session.mu. Arm ReadIfReady without
			// retaining the caller's buffer until the proxy accepts the reply.
			if _, err := c.readIfReady(buf); err == base.ERR_IO_PENDING {
				c.readCount = int(base.ERR_IO_PENDING)
			}
		}
		c.session.mu.Unlock()
		err := waitForHeaders()
		c.session.mu.Lock()
		if c.readCallback {
			c.cancelReadIfReady()
		}
		if err != nil {
			c.session.mu.Unlock()
			return 0, err
		}
		if c.readCount == 0 {
			c.session.mu.Unlock()
			return 0, io.EOF
		}
		if c.readCount > 0 && c.readCount < len(buf) {
			buf = buf[:c.readCount]
		}
	}
	defer c.session.mu.Unlock()
	for {
		if c.disconnected {
			return 0, net.ErrClosed
		}
		if len(buf) == 0 {
			return 0, nil
		}
		if expired(c.readDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		n, err := c.read(buf)
		if err == base.ERR_IO_PENDING {
			c.wait(c.readDeadline)
			c.userBuffer = nil
			c.readCallback = false
			if c.readCount < 0 {
				continue
			}
			n, err = c.readCount, nil
		}
		if err == nil && n == 0 {
			if c.response == nil && c.err != nil {
				return 0, c.err
			}
			return 0, io.EOF
		}
		return n, err
	}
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
	c.changed.Broadcast()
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

func (c *spdyProxyClientSocket) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	s := c.session
	s.mu.Lock()
	defer s.mu.Unlock()
	// A previous write may have timed out with a frame still in flight.
	for c.spdyStream != nil && c.spdyStream.pendingSendData != nil &&
		!c.spdyStream.isLocallyClosed() && c.endStreamState != endStreamSent {
		if expired(c.writeDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		c.wait(c.writeDeadline)
	}
	if expired(c.writeDeadline) {
		return 0, os.ErrDeadlineExceeded
	}
	p, err := c.write(b)
	if err == base.ERR_SOCKET_NOT_CONNECTED {
		if c.disconnected {
			return 0, net.ErrClosed
		}
		err = fmt.Errorf("%w: %w", err, c.writeError())
	}
	if p == nil {
		return 0, c.uploadError(err)
	}

	for c.writeCallback == p {
		if expired(c.writeDeadline) {
			return c.cancelPendingWrite(p), os.ErrDeadlineExceeded
		}
		c.wait(c.writeDeadline)
	}
	sent := p.buffer.BytesConsumed()
	if p.callbackError != nil {
		return sent, c.uploadError(p.callbackError)
	}
	if sent == len(b) {
		return sent, nil
	}
	return sent, c.writeError()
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

// A queued frame can be withdrawn and its reserved credit returned. A frame
// already passed to the shared transport owns a private copy and must finish
// before any subsequent frame. A timed-out Write reports those accepted bytes
// and never retains the caller's buffer after returning.
func (c *spdyProxyClientSocket) cancelPendingWrite(p *pendingSend) int {
	s := c.session
	st := c.spdyStream
	sent := p.buffer.BytesConsumed()
	c.writeCallback = nil
	p.buffer = base.DrainableIOBuffer{}
	if s.inFlightWriteStream == st && s.inFlightWriteFrameType == decoder.Data {
		p.detached = true
		return sent + s.inFlightWriteFrameSize - wire.DataFrameMinimumSize
	}
	st.pendingSendData = nil
	st.pendingSendStatus = moreDataToSend
	st.sendStalledByFlowControl = false
	s.writeQueue.removePendingWritesForStream(st)
	if c.endStreamState == endStreamReceived {
		c.maybeSendEndStream()
	}
	return sent
}

func (c *spdyProxyClientSocket) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	s := c.session
	s.mu.Lock()
	defer s.mu.Unlock()
	var closing *pendingSend
	for {
		st := c.spdyStream
		if c.finComplete || (st != nil && st.ioState == stateHalfClosedLocal) {
			return nil
		}
		if st == nil {
			// A relay closing on EOF must not hide the actual failed FIN.
			if closing != nil && c.err != nil && c.err != base.ERR_ABORTED {
				return c.err
			}
			return c.writeError()
		}
		if expired(c.writeDeadline) {
			if closing != nil && st.pendingSendData == closing {
				c.cancelPendingWrite(closing)
			}
			return os.ErrDeadlineExceeded
		}
		if st.pendingSendData == nil {
			closing = st.sendData(nil, noMoreDataToSend)
		}
		if c.spdyStream != nil {
			c.wait(c.writeDeadline)
		}
	}
}

func (c *spdyProxyClientSocket) SetDeadline(t time.Time) error { return c.setDeadline(t, true, true) }

func (c *spdyProxyClientSocket) SetReadDeadline(t time.Time) error {
	return c.setDeadline(t, true, false)
}

func (c *spdyProxyClientSocket) SetWriteDeadline(t time.Time) error {
	return c.setDeadline(t, false, true)
}

func (c *spdyProxyClientSocket) setDeadline(t time.Time, read, write bool) error {
	c.session.mu.Lock()
	defer c.session.mu.Unlock()
	if c.disconnected {
		return net.ErrClosed
	}
	if read {
		c.readDeadline = t
	}
	if write {
		c.writeDeadline = t
	}
	c.changed.Broadcast()
	return nil
}

func expired(deadline time.Time) bool { return !deadline.IsZero() && !time.Now().Before(deadline) }

func (c *spdyProxyClientSocket) wait(deadline time.Time) {
	if deadline.IsZero() {
		c.changed.Wait()
		return
	}
	t := time.AfterFunc(time.Until(deadline), func() {
		c.session.mu.Lock()
		c.changed.Broadcast()
		c.session.mu.Unlock()
	})
	c.changed.Wait()
	t.Stop()
}
