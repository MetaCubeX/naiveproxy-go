// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/socket_bio_adapter.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"io"
	"net"

	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

const defaultOpenSSLBufferSize = 17 * 1024

// The network sequence owns the BIO. A blocking host read or write
// holds only its own slice of ciphertext until completion.
type socketBIOAdapter struct {
	socket net.Conn

	readBuffer             *socketBuffer
	readOffset, readResult int
	reading                bool
	readErr                error

	writeBuffer            *socketBuffer
	writeOffset, writeUsed int
	writing                bool
	writeErr               error
	owner                  *Conn
}

// The adapter borrows the transport. SSLClientSocketImpl closes it even
// when Init fails before the BIO is installed.
func newSocketBIOAdapter(socket net.Conn, owner *Conn) *socketBIOAdapter {
	return &socketBIOAdapter{socket: socket, owner: owner}
}

func (a *socketBIOAdapter) hasPendingReadData() bool { return a.readResult > 0 }

func (a *socketBIOAdapter) discardReadBuffer() {
	if a.readBuffer != nil {
		releaseSocketBuffer(a.readBuffer)
		a.readBuffer = nil
	}
	a.readResult, a.readOffset = 0, 0
}

// BIORead. Buffered reads and socket read errors take precedence over a
// delayed write failure. Never wait for another read to report that failure.
func (a *socketBIOAdapter) bioRead(out []byte, readBufferCapacity int) (int, error) {
	if a.writeErr != nil && a.readResult == 0 && a.readErr == nil {
		// Reporting a write-side EOF as a net error preserves partial TLS input.
		if a.writeErr == io.EOF || a.writeErr == io.ErrUnexpectedEOF {
			return 0, base.ERR_CONNECTION_CLOSED
		}
		return 0, a.writeErr
	}

	if a.readResult == 0 && a.readErr == nil && !a.reading {
		buf := freeSocketBuffers.Get().(*socketBuffer)
		a.reading = true
		n, result := a.readIfReady(buf[:readBufferCapacity:readBufferCapacity])
		if result == base.ERR_IO_PENDING {
			releaseSocketBuffer(buf)
		}
		if result == base.ERR_READ_IF_READY_NOT_IMPLEMENTED {
			n, result = a.read(buf, readBufferCapacity)
		}
		if result != base.ERR_IO_PENDING {
			a.handleSocketReadResult(buf, readBufferCapacity, n, result)
		}
	}
	if a.reading {
		return 0, bssl.ErrWantRead
	}
	// A Go Read may supply bytes and an error together. Drain the bytes first.
	if a.readResult == 0 && a.readErr != nil {
		return 0, a.readErr
	}

	readData := a.readBuffer[a.readOffset:a.readResult]
	n := copy(out, readData)
	a.readOffset += n
	if a.readOffset == a.readResult {
		a.discardReadBuffer()
	}
	return n, nil
}

func (a *socketBIOAdapter) handleSocketReadResult(buf *socketBuffer, size int, n int, err error) {
	a.reading = false
	if n < 0 || n > size {
		n, err = 0, io.ErrUnexpectedEOF
	}
	if n == 0 && err == nil {
		err = io.EOF
	}
	a.readErr = err
	if n > 0 {
		a.readBuffer, a.readResult = buf, n
	} else {
		releaseSocketBuffer(buf)
	}
}

func (a *socketBIOAdapter) onSocketReadComplete(buf *socketBuffer, size int, n int, err error) {
	c := a.owner
	if c.closed {
		releaseSocketBuffer(buf)
		return
	}
	a.handleSocketReadResult(buf, size, n, err)
	c.onReadReady()
}

func (a *socketBIOAdapter) onSocketReadIfReadyComplete(err error) {
	c := a.owner
	if c.closed {
		return
	}
	a.reading = false
	a.readErr = err
	// A nil result here is readiness, not a zero-byte read.
	c.onReadReady()
}

func (a *socketBIOAdapter) discardWriteBuffer() {
	if a.writeBuffer != nil {
		releaseSocketBuffer(a.writeBuffer)
		a.writeBuffer = nil
	}
	a.writeOffset, a.writeUsed = 0, 0
}

// BIOWrite takes ownership of the ciphertext it can fit. A successful
// return acknowledges the copy, even if SocketWrite finds a socket error.
func (a *socketBIOAdapter) Write(in []byte) (int, error) {
	if len(in) == 0 {
		return 0, nil
	}
	if a.writeErr != nil {
		return 0, a.writeErr
	}
	if a.writeBuffer == nil {
		a.writeBuffer = freeSocketBuffers.Get().(*socketBuffer)
	}
	if a.writeUsed == len(a.writeBuffer) {
		return 0, bssl.ErrWantWrite
	}
	bytesCopied := 0
	remainingCapacity := len(a.writeBuffer) - a.writeOffset
	if a.writeUsed < remainingCapacity {
		chunk := copy(a.writeBuffer[a.writeOffset+a.writeUsed:], in)
		in = in[chunk:]
		bytesCopied += chunk
		a.writeUsed += chunk
	}
	if len(in) > 0 && a.writeUsed < len(a.writeBuffer) {
		writeOffset := a.writeUsed - remainingCapacity
		chunk := copy(a.writeBuffer[writeOffset:a.writeOffset], in)
		bytesCopied += chunk
		a.writeUsed += chunk
	}

	a.socketWrite()

	if a.writeErr != nil && a.reading {
		// Defer synchronous write errors until BIOWrite has returned.
		a.owner.context.Runner.PostTask(a.callOnReadReady)
	}
	return bytesCopied, nil
}

func (a *socketBIOAdapter) socketWrite() {
	for !a.writing && a.writeErr == nil && a.writeUsed > 0 {
		writeSize := a.writeUsed
		if remaining := len(a.writeBuffer) - a.writeOffset; writeSize > remaining {
			writeSize = remaining
		}
		end := a.writeOffset + writeSize

		a.writing = true
		n, err := a.write(a.writeBuffer[a.writeOffset:end:end])
		if err != base.ERR_IO_PENDING {
			a.handleSocketWriteResult(writeSize, n, err)
		}
	}
}

func (a *socketBIOAdapter) handleSocketWriteResult(size int, n int, err error) {
	a.writing = false
	if n < 0 || n > size || n == 0 && err == nil {
		n, err = 0, io.ErrShortWrite
	}
	if err != nil {
		a.writeErr = err
		a.discardWriteBuffer()
		return
	}

	a.writeOffset += n
	a.writeUsed -= n
	if a.writeOffset == len(a.writeBuffer) {
		a.writeOffset = 0
	}
	if a.writeUsed == 0 {
		a.discardWriteBuffer()
	}
}

func (a *socketBIOAdapter) onSocketWriteComplete(size int, n int, err error) {
	c := a.owner
	if c.closed {
		a.writing = false
		a.discardWriteBuffer()
		return
	}
	wasFull := a.writeUsed == len(a.writeBuffer)
	a.handleSocketWriteResult(size, n, err)
	result := a.writeErr // SocketWrite may fail synchronously on the next chunk.
	a.socketWrite()
	if c.alertPending {
		if a.writeUsed == 0 || a.writeErr != nil {
			c.doConnectCallback(c.connectErr)
		}
		return
	}
	if wasFull {
		c.onWriteReady()
	} else if c.closeWrite && (a.writeUsed == 0 || a.writeErr != nil) {
		a.completeCloseWrite()
	}
	if c.closed {
		return
	}

	if result != nil && a.reading {
		c.onReadReady()
	}
}

func (a *socketBIOAdapter) callOnReadReady() {
	c := a.owner
	if !c.closed && a.reading {
		c.onReadReady()
	}
}

func (a *socketBIOAdapter) discardBuffers() {
	a.discardReadBuffer()
	if !a.writing {
		a.discardWriteBuffer()
	}
}
