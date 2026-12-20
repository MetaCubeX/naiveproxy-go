// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_proxy_client_socket.cc and net/quic/quic_proxy_client_socket.cc (pending headers) in NaiveProxy v154.0.8037.49-5.

package http

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
)

// The two proxy sockets use std::optional<bool> read_headers_pending_.
// The header callbacks test presence. OnIOComplete tests equality to false.
type optionalBool uint8

const (
	optionalUnset optionalBool = iota
	optionalFalse
	optionalTrue
)

// fastOpenConn implements STATE_OPEN with read_headers_pending_. Writes may
// start now. The response is processed independently even when the caller
// only writes. A non-200 response body must never become tunnel data.
type fastOpenConn struct {
	spdy.RequestStream
	ready     chan struct{}
	cancel    context.CancelFunc
	err       error // published by closing ready
	closeOnce sync.Once
	mu        sync.Mutex
	deadline  time.Time
	changed   chan struct{}
}

func newFastOpenConn(stream spdy.RequestStream, onHeaders responseCallback) *fastOpenConn {
	ctx, cancel := context.WithCancel(context.Background())
	c := &fastOpenConn{
		RequestStream: stream,
		ready:         make(chan struct{}),
		changed:       make(chan struct{}),
		cancel:        cancel,
	}
	go func() {
		defer cancel()
		resp, err := stream.ReadResponse(ctx)
		if ctx.Err() != nil {
			err = net.ErrClosed
		}
		c.err = onHeaders(ctx, resp, err)
		// OnIOComplete disconnects the socket and delivers the pending
		// read before releasing the stream. Close may itself block.
		close(c.ready)
		if c.err != nil {
			c.closeTransport()
		}
	}()
	return c
}

func (c *fastOpenConn) closeTransport() (err error) {
	c.closeOnce.Do(func() { err = c.RequestStream.Close() })
	return
}

func (c *fastOpenConn) Close() error {
	c.cancel()
	err := c.closeTransport()
	<-c.ready
	return err
}

func (c *fastOpenConn) waitForHeaders() error {
	// OnIOComplete delivers the response error directly to a pending
	// read. Updating a deadline cannot turn it into a new read.
	for {
		select {
		case <-c.ready:
			return c.err
		default:
		}
		c.mu.Lock()
		deadline, changed := c.deadline, c.changed
		c.mu.Unlock()
		var timeout <-chan time.Time
		var timer *time.Timer
		if !deadline.IsZero() {
			d := time.Until(deadline)
			if d <= 0 {
				return os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(d)
			timeout = timer.C
		}
		select {
		case <-c.ready:
			if timer != nil {
				timer.Stop()
			}
			return c.err
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
		case <-timeout:
			// Re-read the deadline in case it changed as the timer fired.
		}
	}
}

func (c *fastOpenConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	select {
	case <-c.ready:
		if err := c.completedError(true); err != nil {
			return 0, err
		}
		return c.RequestStream.Read(b)
	default:
		// SPDY remembers the first DATA callback. QUIC distinguishes a
		// pending read from a fresh ReadBody after RESET_STREAM.
		return c.RequestStream.ReadWithPendingHeaders(b, c.waitForHeaders)
	}
}

// Both proxy sockets reject new I/O in STATE_DISCONNECTED. Keep the
// response error as a cause so a Go caller can still diagnose the refusal.
// A closed SPDY stream continues returning EOF to readers.
func (c *fastOpenConn) completedError(read bool) error {
	if c.err == nil || c.err == net.ErrClosed {
		return c.err
	}
	if c.err == io.EOF {
		if read {
			return io.EOF
		}
		return base.ERR_SOCKET_NOT_CONNECTED
	}
	return fmt.Errorf("%w: %w", base.ERR_SOCKET_NOT_CONNECTED, c.err)
}

func (c *fastOpenConn) writeError() error {
	select {
	case <-c.ready:
		return c.completedError(false)
	default:
		return nil
	}
}

func (c *fastOpenConn) Write(b []byte) (int, error) {
	if err := c.writeError(); err != nil {
		return 0, err
	}
	return c.RequestStream.Write(b)
}

func (c *fastOpenConn) CloseWrite() error {
	if err := c.writeError(); err != nil {
		return err
	}
	return c.RequestStream.CloseWrite()
}

func (c *fastOpenConn) setDeadline(t time.Time, alsoWrite bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var err error
	if alsoWrite {
		err = c.RequestStream.SetDeadline(t)
	} else {
		err = c.RequestStream.SetReadDeadline(t)
	}
	if err != nil {
		return err
	}
	c.deadline = t
	close(c.changed)
	c.changed = make(chan struct{})
	return nil
}

func (c *fastOpenConn) SetDeadline(t time.Time) error { return c.setDeadline(t, true) }

func (c *fastOpenConn) SetReadDeadline(t time.Time) error { return c.setDeadline(t, false) }

var _ net.Conn = (*fastOpenConn)(nil)
