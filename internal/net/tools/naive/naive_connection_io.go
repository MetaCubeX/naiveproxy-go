// Copyright 2018 The Chromium Authors. All rights reserved.
// Copyright 2018 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go socket ownership and completion callbacks for net/tools/naive/naive_connection.cc.

package naive

import (
	"io"
	"net"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

func (c *connection) LocalAddr() net.Addr  { return c.server.transportSocket.LocalAddr() }
func (c *connection) RemoteAddr() net.Addr { return c.server.transportSocket.RemoteAddr() }

func (c *connection) Close() error {
	if c.closeLocal() {
		// The client-side Pull owns the remaining drain and disconnect.
		return nil
	}
	if c.proxy.session != nil {
		c.proxy.session.Runner.Call(func() { c.disconnect(net.ErrClosed) })
	} else {
		c.disconnect(net.ErrClosed)
	}
	return nil
}

// Invalidate outstanding callbacks before disconnecting either endpoint.
// A blocking host operation can still own a buffer. Drop that reference
// without returning it to the pool until the host is done with it.
func (c *connection) finishOnce(f func()) {
	if c.disconnected {
		return
	}
	c.disconnected = true
	f()
	if c.server != nil {
		c.server.cancelPendingIO()
	}
	c.readBuffers = [numDirections]*relayBuffer{}
	c.writeBuffers = [numDirections]base.DrainableIOBuffer{}
	c.serverSocketHandle.Disconnect()
	c.serverSocketHandle.Reset()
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
	if to == serverSide {
		return c.server.Write(data, c.onServerWrite)
	}
	return c.clientSocket.push(data, c.resumeClientPush)
}

// Only the Go caller waits on clientSocket.changed. It arms at most one
// resumption per direction and never calls protocol code under its lock.
func (c *connection) resumeClientPull() {
	c.proxy.session.Runner.PostTask(func() { c.pull(clientSide, serverSide) })
}

func (c *connection) resumeClientPush() {
	c.proxy.session.Runner.PostTask(func() {
		n := c.writeBuffers[clientSide].BytesRemaining()
		c.onPushComplete(serverSide, clientSide, n, nil)
	})
}

func (c *connection) onServerRead(n int, err error) {
	c.onPullComplete(serverSide, clientSide, n, err)
}

func (c *connection) onServerWrite(n int, err error) {
	c.onPushComplete(clientSide, serverSide, n, err)
}

func (c *connection) onFinishWrite(_ int, err error) {
	if c.disconnected {
		return
	}
	c.finPending = false
	c.clientSocket.finishWrite(err)
	if c.errors[serverSide] == io.EOF {
		c.onPullError(serverSide, clientSide, io.EOF)
	}
}
