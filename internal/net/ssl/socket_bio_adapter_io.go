// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go transport bindings for net/socket/socket_bio_adapter.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bufio"
	"io"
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
	return a.socket != nil && a.readErr == nil && (a.writeErr == nil || a.writeErr == base.ERR_IO_PENDING)
}

func (a *socketBIOAdapter) isConnectedAndIdle() bool {
	if socket, ok := a.socket.(interface{ IsConnectedAndIdle() bool }); ok {
		return socket.IsConnectedAndIdle()
	}
	// Do not inspect a bufio.Reader while a blocking Read owns it.
	return a.isConnected() && (a.readResult == int(base.ERR_IO_PENDING) || a.bufferedInput() == 0)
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
		a.owner.context.Runner.PostTask(func() {
			if !a.owner.closed {
				a.onSocketReadIfReadyComplete(err)
			}
		})
	})
	if n == 0 && err == nil || err == base.ERR_IO_PENDING {
		return 0, base.ERR_IO_PENDING
	}
	return socketReadResult(len(out), n, err)
}

func socketReadResult(size, n int, err error) (int, error) {
	if n < 0 || n > size {
		return 0, io.ErrUnexpectedEOF
	}
	return n, err
}

func (a *socketBIOAdapter) read(out []byte) (int, error) {
	if buffered := a.bufferedInput(); buffered != 0 {
		// Preserve host accounting by reading through the socket.
		if len(out) > buffered {
			out = out[:buffered:buffered]
		}
		n, err := a.socket.Read(out)
		return socketReadResult(len(out), n, err)
	}
	go func() {
		n, err := a.socket.Read(out)
		a.owner.context.Runner.PostTask(func() {
			if a.owner.closed {
				a.discardReadBuffer()
				return
			}
			a.onSocketReadComplete(socketReadResult(len(out), n, err))
		})
	}()
	return 0, base.ERR_IO_PENDING
}

func socketWriteResult(size, n int, err error) (int, error) {
	if n < 0 || n > size || n == 0 && err == nil {
		return 0, io.ErrShortWrite
	}
	return n, err
}

// write transfers only the contiguous prefix to the transport. The BIO
// owns the rest of the ring while this write is outstanding.
func (a *socketBIOAdapter) write(in []byte) (int, error) {
	size := len(in)
	complete := func(n int, err error) {
		c := a.owner
		c.context.Runner.PostTask(func() {
			// A disconnected socket still owns the ring until Write returns.
			if c.closed {
				a.writeErr = nil
				a.discardWriteBuffer()
				return
			}
			a.onSocketWriteComplete(socketWriteResult(size, n, err))
			if !c.closed && a.writeUsed == 0 {
				c.onWriteDrained()
			}
		})
	}
	if socket, ok := a.socket.(asyncWriteSocket); ok {
		written, err := socket.WriteAsync(in, complete)
		if written == 0 && err == nil || err == base.ERR_IO_PENDING {
			return 0, base.ERR_IO_PENDING
		}
		return socketWriteResult(size, written, err)
	}
	go func() { complete(a.socket.Write(in)) }()
	return 0, base.ERR_IO_PENDING
}
