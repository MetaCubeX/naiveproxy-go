// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go transport bindings for net/socket/socket_bio_adapter.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bufio"
	"errors"
	"net"
	"sync"
	"time"

	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

type socketBuffer [defaultOpenSSLBufferSize]byte

var freeSocketBuffers = sync.Pool{New: func() any { return new(socketBuffer) }}

func releaseSocketBuffer(buf *socketBuffer) {
	// Buffers passed to a host may be reused by a different host.
	*buf = socketBuffer{}
	freeSocketBuffers.Put(buf)
}

// StreamSocket::ReadIfReady may return immediately with bytes or an error.
// A host arms the callback with (0, nil), a ClientSocket with ERR_IO_PENDING.
// Neither retains p. A nil callback result allows a retry. A host uses
// io.EOF. A ClientSocket can return (0, nil) for synchronous EOF.
// Ordinary net.Conn implementations take the StreamSocket::Read branch.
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

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func deadlineReached(at time.Time) bool {
	return !at.IsZero() && !time.Now().Before(at)
}

// A StreamSocket can inspect the transport without consuming data. An
// ordinary net.Conn only exposes errors observed by the BIO. A deadline
// expiring on a prior operation does not mean the connection is closed.
func (a *socketBIOAdapter) isConnected() bool {
	if socket, ok := a.Conn.(interface{ IsConnected() bool }); ok {
		return socket.IsConnected()
	}
	return a.Conn != nil && (a.readErr == nil || isTimeout(a.readErr)) &&
		(a.writeErr == nil || isTimeout(a.writeErr))
}

func (a *socketBIOAdapter) isConnectedAndIdle() bool {
	if socket, ok := a.Conn.(interface{ IsConnectedAndIdle() bool }); ok {
		return socket.IsConnectedAndIdle()
	}
	// Do not inspect a bufio.Reader while a blocking Read owns it.
	return a.isConnected() && (a.reading || a.bufferedInput() == 0)
}

func (a *socketBIOAdapter) bufferedInput() int {
	if socket, ok := a.Conn.(bufferedReadSocket); ok {
		if r := socket.Reader(); r != nil && r.Buffered() != 0 && r.Buffered() == socket.Buffered() {
			return r.Buffered()
		}
	}
	return 0
}

// readIfReady and read implement the two StreamSocket operations. The
// former never retains a caller's buffer on ERR_IO_PENDING. The latter
// transfers the buffer to the goroutine that completes the read.
func (a *socketBIOAdapter) readIfReady(out []byte, epoch uint64) (int, error) {
	socket, ok := a.Conn.(readIfReadySocket)
	if !ok {
		return 0, base.ERR_READ_IF_READY_NOT_IMPLEMENTED
	}
	n, err := socket.ReadIfReady(out, func(err error) {
		a.owner.dispatch(func() { a.onSocketReadIfReadyComplete(epoch, err) })
	})
	if n == 0 && err == nil {
		if _, client := socket.(ClientSocket); !client {
			err = base.ERR_IO_PENDING
		}
	}
	if err == base.ERR_IO_PENDING {
		return 0, bssl.ErrWantRead
	}
	return n, err
}

func (a *socketBIOAdapter) read(buf *socketBuffer, size int, epoch uint64) (int, error) {
	if buffered := a.bufferedInput(); buffered != 0 {
		// Preserve host accounting by reading through the socket.
		if size > buffered {
			size = buffered
		}
		return a.Conn.Read(buf[:size:size])
	}
	go func() {
		n, err := a.Conn.Read(buf[:size:size])
		a.owner.dispatch(func() { a.onSocketReadComplete(buf, size, epoch, n, err) })
	}()
	return 0, bssl.ErrWantRead
}

// write transfers only the contiguous prefix to the transport. The BIO
// owns the rest of the ring while this write is outstanding.
func (a *socketBIOAdapter) write(in []byte, epoch uint64) (int, error) {
	size := len(in)
	if socket, ok := a.Conn.(asyncWriteSocket); ok {
		written, err := socket.WriteAsync(in, func(n int, err error) {
			a.owner.dispatch(func() { a.onSocketWriteComplete(size, epoch, n, err) })
		})
		if written == 0 && err == nil || err == base.ERR_IO_PENDING {
			return 0, bssl.ErrWantWrite
		}
		return written, err
	}
	go func() {
		written, err := a.Conn.Write(in)
		a.owner.dispatch(func() { a.onSocketWriteComplete(size, epoch, written, err) })
	}()
	return 0, bssl.ErrWantWrite
}

// A write timeout can be reset for established streams. During Connect,
// the read waiting for the peer's next flight cannot outlive a failed write.
func (a *socketBIOAdapter) writeInterruptsRead(err error) bool {
	return err != nil && (!isTimeout(err) || a.owner != nil && a.owner.connecting)
}

// CloseWrite also waits on a non-full write ring. Draining it must not
// signal read readiness.
func (a *socketBIOAdapter) completeCloseWrite() {
	if a.writeUsed != 0 && a.writeErr == nil {
		return
	}
	c := a.owner
	if c.userWrite.pending && c.userWrite.closeWrite {
		n, err := c.flushCloseWrite()
		if !bssl.WantsIO(err) {
			done := c.userWrite.complete
			c.doWriteCallback(n, err)
			c.changed.Broadcast()
			if done != nil {
				c.mu.Unlock()
				done(n, err)
				c.mu.Lock()
			}
		}
	}
}
