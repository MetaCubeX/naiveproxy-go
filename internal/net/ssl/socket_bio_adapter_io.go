// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go transport bindings for net/socket/socket_bio_adapter.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bufio"
	"sync"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

type socketBuffer [defaultOpenSSLBufferSize]byte

var freeSocketBuffers = sync.Pool{New: func() any { return new(socketBuffer) }}

func releaseSocketBuffer(buf *socketBuffer) {
	// Buffers passed to a host may be reused by a different host.
	*buf = socketBuffer{}
	freeSocketBuffers.Put(buf)
}

// A host ReadIfReady retains only the callback on (0, nil). It reports
// synchronous EOF with io.EOF. A regular net.Conn takes the Read branch.
type readIfReadySocket interface {
	ReadIfReady(p []byte, ready func(error)) (int, error)
}

// A host such as mihomo's BufferedConn can also expose already buffered
// input. Require the reader as well: Buffered alone may describe a writer.
type bufferedReadSocket interface {
	Reader() *bufio.Reader
	Buffered() int
}

// A nonblocking StreamSocket::Write reports (0, nil) for a pending write
// and owns p until it invokes complete. Both optional APIs deliver callbacks
// asynchronously, only for pending operations.
type asyncWriteSocket interface {
	WriteAsync(p []byte, complete func(int, error)) (int, error)
}

// An ordinary net.Conn only exposes errors observed by the BIO.
func (a *socketBIOAdapter) isConnected() bool {
	if socket, ok := a.socket.(interface{ IsConnected() bool }); ok {
		return socket.IsConnected()
	}
	return a.socket != nil && a.readErr == nil && a.writeErr == nil
}

func (a *socketBIOAdapter) isConnectedAndIdle() bool {
	if socket, ok := a.socket.(interface{ IsConnectedAndIdle() bool }); ok {
		return socket.IsConnectedAndIdle()
	}
	// Do not inspect a bufio.Reader while a blocking Read owns it.
	return a.isConnected() && (a.reading || a.bufferedInput() == 0)
}

func (a *socketBIOAdapter) bufferedInput() int {
	if socket, ok := a.socket.(bufferedReadSocket); ok {
		if r := socket.Reader(); r != nil && r.Buffered() != 0 && r.Buffered() == socket.Buffered() {
			return r.Buffered()
		}
	}
	return 0
}

func (a *socketBIOAdapter) Read(out []byte) (int, error) {
	if len(out) == 0 {
		return 0, nil
	}
	return a.bioRead(out, defaultOpenSSLBufferSize)
}

// readIfReady and read implement the two StreamSocket operations. The
// former never retains a caller's buffer on ERR_IO_PENDING. The latter
// transfers the buffer to the goroutine that completes the read.
func (a *socketBIOAdapter) readIfReady(out []byte) (int, error) {
	socket, ok := a.socket.(readIfReadySocket)
	if !ok {
		return 0, base.ERR_READ_IF_READY_NOT_IMPLEMENTED
	}
	n, err := socket.ReadIfReady(out, func(err error) {
		a.owner.context.Runner.PostTask(func() { a.onSocketReadIfReadyComplete(err) })
	})
	if n == 0 && err == nil || err == base.ERR_IO_PENDING {
		return 0, base.ERR_IO_PENDING
	}
	return n, err
}

func (a *socketBIOAdapter) read(buf *socketBuffer, size int) (int, error) {
	if buffered := a.bufferedInput(); buffered != 0 {
		// Preserve host accounting by reading through the socket.
		if size > buffered {
			size = buffered
		}
		return a.socket.Read(buf[:size:size])
	}
	go func() {
		n, err := a.socket.Read(buf[:size:size])
		a.owner.context.Runner.PostTask(func() { a.onSocketReadComplete(buf, size, n, err) })
	}()
	return 0, base.ERR_IO_PENDING
}

// write transfers only the contiguous prefix to the transport. The BIO
// owns the rest of the ring while this write is outstanding.
func (a *socketBIOAdapter) write(in []byte) (int, error) {
	size := len(in)
	if socket, ok := a.socket.(asyncWriteSocket); ok {
		written, err := socket.WriteAsync(in, func(n int, err error) {
			a.owner.context.Runner.PostTask(func() { a.onSocketWriteComplete(size, n, err) })
		})
		if written == 0 && err == nil || err == base.ERR_IO_PENDING {
			return 0, base.ERR_IO_PENDING
		}
		return written, err
	}
	go func() {
		written, err := a.socket.Write(in)
		a.owner.context.Runner.PostTask(func() { a.onSocketWriteComplete(size, written, err) })
	}()
	return 0, base.ERR_IO_PENDING
}

// CloseWrite also waits on a non-full write ring. Draining it must not
// signal read readiness.
func (a *socketBIOAdapter) completeCloseWrite() {
	c := a.owner
	if n, err := c.flushCloseWrite(); err != base.ERR_IO_PENDING {
		c.doWriteCallback(n, err)
	}
}
