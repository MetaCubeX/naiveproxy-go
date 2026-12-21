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
	readErr                error

	writeBuffer            *socketBuffer
	writeOffset, writeUsed int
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
	if a.writeErr != nil && a.writeErr != base.ERR_IO_PENDING && a.readResult <= 0 && a.readErr == nil {
		// Reporting a write-side EOF as a net error preserves partial TLS input.
		if a.writeErr == io.EOF || a.writeErr == io.ErrUnexpectedEOF {
			return 0, base.ERR_CONNECTION_CLOSED
		}
		return 0, a.writeErr
	}

	if a.readResult == 0 && a.readErr == nil {
		a.readBuffer = freeSocketBuffers.Get().(*socketBuffer)
		a.readResult = int(base.ERR_IO_PENDING)
		buf := a.readBuffer[:readBufferCapacity:readBufferCapacity]
		n, result := a.readIfReady(buf)
		if result == base.ERR_IO_PENDING {
			releaseSocketBuffer(a.readBuffer)
			a.readBuffer = nil
		}
		if result == base.ERR_READ_IF_READY_NOT_IMPLEMENTED {
			n, result = a.read(buf)
		}
		if result != base.ERR_IO_PENDING {
			a.handleSocketReadResult(n, result)
		}
	}
	if a.readResult == int(base.ERR_IO_PENDING) {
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

func (a *socketBIOAdapter) handleSocketReadResult(n int, err error) {
	if n == 0 && err == nil {
		err = io.EOF
	}
	a.readResult, a.readErr = n, err
	if a.readResult == 0 {
		a.discardReadBuffer()
	}
}

func (a *socketBIOAdapter) onSocketReadComplete(n int, err error) {
	a.handleSocketReadResult(n, err)
	a.owner.onReadReady()
}

func (a *socketBIOAdapter) onSocketReadIfReadyComplete(err error) {
	// A nil result here is readiness, not a zero-byte read.
	a.readResult, a.readErr = 0, err
	a.owner.onReadReady()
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
	if a.writeErr != nil && a.writeErr != base.ERR_IO_PENDING {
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

	if a.writeErr != nil && a.writeErr != base.ERR_IO_PENDING && a.readResult == int(base.ERR_IO_PENDING) {
		// Defer synchronous write errors until BIOWrite has returned.
		a.owner.context.Runner.PostTask(a.callOnReadReady)
	}
	return bytesCopied, nil
}

func (a *socketBIOAdapter) socketWrite() {
	for a.writeErr == nil && a.writeUsed > 0 {
		writeSize := a.writeUsed
		if remaining := len(a.writeBuffer) - a.writeOffset; writeSize > remaining {
			writeSize = remaining
		}
		end := a.writeOffset + writeSize

		a.writeErr = base.ERR_IO_PENDING
		n, err := a.write(a.writeBuffer[a.writeOffset:end:end])
		if err != base.ERR_IO_PENDING {
			a.handleSocketWriteResult(n, err)
		}
	}
}

func (a *socketBIOAdapter) handleSocketWriteResult(n int, err error) {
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
	a.writeErr = nil
	if a.writeUsed == 0 {
		a.discardWriteBuffer()
	}
}

func (a *socketBIOAdapter) onSocketWriteComplete(n int, err error) {
	wasFull := a.writeUsed == len(a.writeBuffer)
	a.handleSocketWriteResult(n, err)
	a.socketWrite()
	if wasFull {
		a.owner.onWriteReady()
		if a.owner.closed {
			return
		}
	}
	// SocketWrite may have failed on a later chunk. Only the result
	// that triggered this callback can signal read readiness here.
	if err != nil && a.readResult == int(base.ERR_IO_PENDING) {
		a.owner.onReadReady()
	}
}

func (a *socketBIOAdapter) callOnReadReady() {
	c := a.owner
	if !c.closed && a.readResult == int(base.ERR_IO_PENDING) {
		c.onReadReady()
	}
}

func (a *socketBIOAdapter) discardBuffers() {
	if a.readResult != int(base.ERR_IO_PENDING) {
		a.discardReadBuffer()
	}
	if a.writeErr != base.ERR_IO_PENDING {
		a.discardWriteBuffer()
	}
}
