// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

// Wire tests submit their own HTTP headers. Use the real socket for
// transport callbacks and retain the raw response for wire assertions.
type testSpdyStream struct {
	*spdyStream
	*spdyProxyClientSocket
	headersSent bool
	rawHeaders  *common.HttpHeaderBlock
	received    chan error
	read, write testOperation
}

func bindTestStream(st *spdyStream) *testSpdyStream {
	c := &testSpdyStream{
		spdyStream: st,
		spdyProxyClientSocket: &spdyProxyClientSocket{
			spdyStream: st, transport: st.Transport(), runner: st.session.runner, useFastOpen: true,
			nextState: spdyOpen, readHeadersPending: optionalTrue,
		},
	}
	st.SetDelegate(c)
	return c
}

func (c *testSpdyStream) waitForHeadersSent(done chan error) {
	c.nextState, c.readHeadersPending = spdySendRequestComplete, optionalUnset
	c.readCallback = func(_ int, rv error) {
		c.headersSent = rv == nil
		if done != nil {
			done <- rv
		}
	}
}

func (c *testSpdyStream) OnHeadersReceived(headers *common.HttpHeaderBlock) {
	// Test readers inspect the headers off the network sequence.
	c.rawHeaders = headers.Clone()
	c.spdyProxyClientSocket.OnHeadersReceived(headers)
	if c.received != nil {
		c.received <- nil
		c.received = nil
	}
}

func (c *testSpdyStream) OnClose(err error) {
	c.spdyProxyClientSocket.OnClose(err)
	if c.received != nil {
		if err == nil {
			err = base.ERR_CONNECTION_CLOSED
		}
		c.received <- err
		c.received = nil
	}
}

type testOperation struct {
	done chan writeResult
}

func (op *testOperation) complete(n int, err error) {
	if op.done == nil {
		return
	}
	op.done <- writeResult{n, err}
	op.done = nil
}

func (c *testSpdyStream) await(op *testOperation, start func(func(int, error)) (int, error)) (int, error) {
	done := make(chan writeResult, 1)
	c.session.call(func() {
		op.done = done
		if c.closed {
			op.complete(0, net.ErrClosed)
			return
		}
		n, err := start(op.complete)
		if err != base.ERR_IO_PENDING {
			op.complete(n, err)
		}
	})
	r := <-done
	return r.n, r.err
}

func (c *testSpdyStream) SetPriority(priority base.RequestPriority) {
	c.session.call(func() { c.spdyStream.SetPriority(priority) })
}

func (c *testSpdyStream) SendRequestHeadersAndWait(ctx context.Context, headers *common.HttpHeaderBlock, endStream bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	done := make(chan error, 1)
	c.session.call(func() {
		c.waitForHeadersSent(done)
		status := spdy.MoreDataToSend
		if endStream {
			status = spdy.NoMoreDataToSend
		}
		if rv := c.SendRequestHeaders(headers, status); rv != base.ERR_IO_PENDING {
			done <- rv
		}
	})
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *testSpdyStream) ReadResponse(ctx context.Context) (*common.HttpHeaderBlock, error) {
	done := make(chan error, 1)
	c.session.call(func() {
		if c.rawHeaders != nil {
			done <- nil
		} else if c.err != nil {
			done <- c.err
		} else if c.isClosed() {
			done <- base.ERR_CONNECTION_CLOSED
		} else {
			c.received = done
		}
	})
	select {
	case err := <-done:
		return c.rawHeaders, err
	case <-ctx.Done():
		c.Close()
		return nil, ctx.Err()
	}
}

func (c *testSpdyStream) Read(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	return c.await(&c.read, func(done func(int, error)) (int, error) {
		return c.ReadAsync(buf, done)
	})
}

func (c *testSpdyStream) Write(b []byte) (int, error) {
	return c.await(&c.write, func(done func(int, error)) (int, error) {
		n, rv := c.WriteAsync(b, done)
		if errors.Is(rv, base.ERR_SOCKET_NOT_CONNECTED) {
			rv = fmt.Errorf("%w: %w", rv, c.writeError())
		}
		return n, rv
	})
}

func (c *testSpdyStream) CloseWrite() error {
	_, err := c.await(&c.write, func(done func(int, error)) (int, error) {
		return 0, c.CloseWriteAsync(done)
	})
	return err
}

func (c *testSpdyStream) Close() error {
	c.session.call(func() {
		c.spdyProxyClientSocket.Close()
		c.read.complete(0, net.ErrClosed)
		c.write.complete(0, net.ErrClosed)
	})
	return nil
}
