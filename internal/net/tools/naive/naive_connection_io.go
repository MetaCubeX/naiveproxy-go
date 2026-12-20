// Copyright 2018 The Chromium Authors. All rights reserved.
// Copyright 2018 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go socket ownership and blocking relay loops for net/tools/naive/naive_connection.cc.

package naive

import (
	"context"
	"io"
	"net"
	"time"
)

// A posted callback owns the handle. If cancellation loses that race,
// wait for the callback before disconnecting or releasing the handle.
func (c *connection) waitForConnect(ctx context.Context, ready <-chan error) error {
	select {
	case result := <-ready:
		return result
	case <-ctx.Done():
		if !c.serverSocketHandle.CancelRequest(true) {
			<-ready
		}
		return ctx.Err()
	}
}

func (c *connection) LocalAddr() net.Addr  { return c.server.transportSocket.LocalAddr() }
func (c *connection) RemoteAddr() net.Addr { return c.server.transportSocket.RemoteAddr() }

func (c *connection) Close() error {
	if c.closeLocal() {
		// The client-side Pull owns the remaining drain and disconnect.
		return nil
	}
	return c.abort(net.ErrClosed)
}

func (c *connection) abort(reason error) error {
	err := c.disconnect(reason)
	c.workers.Wait()
	return err
}

// Serialize terminal callbacks from the two goroutines and invalidate
// both Pulls before the first socket wakes up the opposite direction.
// DeleteSoon destroys the handle after the owner removes its connection.
func (c *connection) finishOnce(f func()) {
	c.closeOnce.Do(func() {
		defer c.proxy.wg.Done()
		c.disconnected.Store(true)
		f()
		c.serverSocketHandle.Reset()
	})
}

// Keep a null time distinct from a write at the creation tick. Each
// direction has one writer and the cleanup loop reads both independently.
func (c *connection) setLastWriteTime(to direction, now time.Time) {
	c.lastWriteTime[to].Store(int64(now.Sub(c.createdAt)) + 1)
}

func (c *connection) writeTime(side direction) time.Time {
	stamp := c.lastWriteTime[side].Load()
	if stamp == 0 {
		// TimeTicks() is zero on the system clock, not the connection
		// creation tick. It can be less than one timeout ago after boot.
		return c.proxy.nullTicks
	}
	return c.createdAt.Add(time.Duration(stamp - 1))
}

// Go can report both a prefix and a terminal error. Never advance
// a DrainableIOBuffer by an invalid count or retry a stalled Write.
func writeResult(size, n int, err error) (int, error) {
	if n < 0 || n > size || n == 0 && err == nil {
		return 0, io.ErrShortWrite
	}
	return n, err
}

// Go reports a prefix even on failure. Neither the frame header nor
// the padding counts towards the application's write.
func writtenPayload(sent, payloadLen int) int {
	sent -= frameHeaderSize
	if sent < 0 {
		return 0
	}
	if sent > payloadLen {
		return payloadLen
	}
	return sent
}

func (c *connection) write(to direction, data []byte) (int, error) {
	var n int
	var err error
	if to == serverSide {
		n, err = c.server.write(data)
	} else {
		n, err = c.clientSocket.push(data)
	}
	return writeResult(len(data), n, err)
}

// Each direction has a worker. The server reads into the same buffer
// after each Push. The local queue hands over a fresh one on each Pull.
func (c *connection) relay(from, to direction) {
	defer c.proxy.wg.Done()
	defer c.workers.Done()
	if from == clientSide {
		err := c.pull(from, to, nil)
		c.clientSocket.finishWrite(err)
		return
	}
	buf := relayBuffers.Get().(*relayBuffer)
	defer recycleBuffer(buf)
	_ = c.pull(from, to, buf)
}
