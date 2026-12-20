// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package http2

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

// Blocking bindings for wire tests. Observe the same delegate events as CONNECT.
type testStreamDelegate struct {
	sent, received chan error
}

func (d *testStreamDelegate) OnHeadersSent() {
	if d.sent != nil {
		d.sent <- nil
		d.sent = nil
	}
}

func (d *testStreamDelegate) OnHeadersReceived(*common.HttpHeaderBlock) {
	if d.received != nil {
		d.received <- nil
		d.received = nil
	}
}

func (d *testStreamDelegate) OnClose(err error) {
	if d.sent != nil {
		d.sent <- err
	}
	if d.received != nil {
		d.received <- err
	}
}

func (c *spdyProxyClientSocket) SendRequestHeadersAndWait(ctx context.Context, headers *common.HttpHeaderBlock, endStream bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	done := make(chan error, 1)
	c.SetDelegate(&testStreamDelegate{sent: done})
	if rv := c.SendRequestHeaders(headers, endStream); rv != base.ERR_IO_PENDING {
		return rv
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *spdyProxyClientSocket) ReadResponse(ctx context.Context) (*common.HttpHeaderBlock, error) {
	c.session.mu.Lock()
	if c.response != nil {
		response := c.response
		c.session.mu.Unlock()
		return response, nil
	}
	if err := c.checkStream(); err != nil {
		c.session.mu.Unlock()
		return nil, err
	}
	done := make(chan error, 1)
	c.headerDelegate = &testStreamDelegate{received: done}
	c.session.mu.Unlock()
	select {
	case err := <-done:
		return c.response, err
	case <-ctx.Done():
		c.Close()
		return nil, ctx.Err()
	}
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
	c.notifyWaiters()
	return nil
}

func (c *spdyProxyClientSocket) wait(deadline time.Time) {
	if c.changed == nil {
		c.changed = sync.NewCond(&c.session.mu)
	}
	if deadline.IsZero() {
		c.changed.Wait()
		return
	}
	t := time.AfterFunc(time.Until(deadline), func() {
		c.session.mu.Lock()
		c.notifyWaiters()
		c.session.mu.Unlock()
	})
	c.changed.Wait()
	t.Stop()
}
