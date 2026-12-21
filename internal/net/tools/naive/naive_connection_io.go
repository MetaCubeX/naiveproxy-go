// Copyright 2018 The Chromium Authors. All rights reserved.
// Copyright 2018 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go socket ownership and completion callbacks for net/tools/naive/naive_connection.cc.

package naive

import (
	"errors"
	"io"
	"net"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http"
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

func (c *connection) read(from direction) (int, error) {
	// The application hands off its queued block. Reuse the server block
	// only after the preceding Push has released it.
	if from == clientSide {
		buf, n, err := c.clientSocket.pull(c.resumeClientPull)
		c.readBuffers[from] = buf
		return n, err
	}
	if err := c.serverReadErr; err != nil {
		c.serverReadErr = nil
		return c.serverReadResult(0, err)
	}
	if c.readBuffers[from] == nil {
		c.readBuffers[from] = relayBuffers.Get().(*relayBuffer)
	}
	return c.serverReadResult(c.server.Read(c.readBuffers[from][:], c.onServerRead))
}

// Deliver a final prefix before its error, even if the relay yields in
// between. A peer may send EOF before the host completes our FIN. In
// that case OnFinishWrite resumes the pending read.
func (c *connection) serverReadResult(n int, err error) (int, error) {
	if n > 0 {
		c.serverReadErr = err
		return n, nil
	}
	if c.finPending && (err == io.EOF || err == nil) {
		c.errors[serverSide] = io.EOF
		return 0, base.ERR_IO_PENDING
	}
	return n, err
}

func (c *connection) releaseWriteBuffer(from, to direction) {
	c.writeBuffers[to] = base.DrainableIOBuffer{}
	if from == clientSide {
		recycleBuffer(c.readBuffers[from])
		c.readBuffers[from] = nil
	}
}

// A local Close leaves accepted uploads for the upstream Pull. A
// completed HTTP response can likewise have data waiting for Read.
func (c *connection) deferDisconnect(to direction, err error) bool {
	if to == serverSide && errors.Is(err, http.ErrResponseComplete) && c.clientSocket.stopWriting() {
		c.clientSocket.finishWrite(err)
		return true
	}
	return to == clientSide && err == net.ErrClosed
}

// CloseWrite drains every accepted application write before FIN.
// There will be no further Pull in this direction.
func (c *connection) finishWrite() {
	c.finPending = true
	if rv := c.server.transportSocket.CloseWriteAsync(c.onFinishWrite); rv != base.ERR_IO_PENDING {
		c.onFinishWrite(0, rv)
	}
}

func (c *connection) write(to direction, data []byte) (int, error) {
	if to == serverSide {
		n, err := c.server.Write(data, c.onServerWrite)
		return writeResult(len(data), n, err)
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
	if n, err = c.serverReadResult(n, err); err != base.ERR_IO_PENDING {
		c.onPullComplete(serverSide, clientSide, n, err)
	}
}

func (c *connection) onServerWrite(n int, err error) {
	n, err = writeResult(c.writeBuffers[serverSide].BytesRemaining(), n, err)
	c.onPushComplete(clientSide, serverSide, n, err)
}

func (c *connection) onFinishWrite(_ int, err error) {
	if !c.isConnected(serverSide) {
		return
	}
	c.finPending = false
	c.clientSocket.finishWrite(err)
	if c.errors[serverSide] == io.EOF {
		c.onServerRead(0, io.EOF)
	}
}
