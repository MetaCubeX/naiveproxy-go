// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_proxy_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package http2

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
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

// Only the wire tests block on a single stream. Run the same asynchronous
// operations as the relay and wait outside the network sequence.
type testStream struct {
	*Stream
	read, write testOperation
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

func (c *testStream) await(op *testOperation, start func(func(int, error)) (int, error)) (int, error) {
	done := make(chan writeResult, 1)
	c.session.call(func() {
		op.done = done
		if c.disconnected {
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

func (c *testStream) SetPriority(priority spdy.Priority) (err error) {
	c.session.call(func() { err = c.Stream.SetPriority(priority) })
	return
}

func (c *testStream) SendRequestHeadersAndWait(ctx context.Context, headers *common.HttpHeaderBlock, endStream bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	done := make(chan error, 1)
	c.session.call(func() {
		c.SetDelegate(&testStreamDelegate{sent: done})
		if rv := c.SendRequestHeaders(headers, endStream); rv != base.ERR_IO_PENDING {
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

func (c *testStream) ReadResponse(ctx context.Context) (*common.HttpHeaderBlock, error) {
	done := make(chan error, 1)
	c.session.call(func() {
		if c.response != nil {
			done <- nil
		} else if err := c.checkStream(); err != nil {
			done <- err
		} else {
			c.SetDelegate(&testStreamDelegate{received: done})
		}
	})
	select {
	case err := <-done:
		return c.response, err
	case <-ctx.Done():
		c.Close()
		return nil, ctx.Err()
	}
}

func (c *testStream) Read(buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	return c.await(&c.read, func(done func(int, error)) (int, error) {
		return c.ReadAsync(buf, done)
	})
}

func (c *testStream) Write(b []byte) (int, error) {
	return c.await(&c.write, func(done func(int, error)) (int, error) {
		n, rv := c.WriteAsync(b, done)
		if errors.Is(rv, base.ERR_SOCKET_NOT_CONNECTED) {
			rv = fmt.Errorf("%w: %w", rv, c.writeError())
		}
		return n, rv
	})
}

func (c *testStream) CloseWrite() error {
	_, err := c.await(&c.write, func(done func(int, error)) (int, error) {
		return 0, c.CloseWriteAsync(done)
	})
	return err
}

func (c *testStream) Close() error {
	c.session.call(func() {
		c.Stream.Close()
		c.read.complete(0, net.ErrClosed)
		c.write.complete(0, net.ErrClosed)
	})
	return nil
}
