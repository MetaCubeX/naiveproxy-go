// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/socket_bio_adapter.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"io"

	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

const defaultOpenSSLBufferSize = 17 * 1024

// The network sequence owns the BIO. A blocking host read or write
// holds only its own slice of ciphertext until completion.
type socketBIOAdapter struct {
	socket                      *base.HostStream
	readCallback, writeCallback func(int, error)
	readIfReadyCallback         func(error)

	readBuffer             []byte
	readOffset, readResult int
	readError              error

	writeBuffer                  *socketBuffer
	writeOffset, writeBufferUsed int
	writeError                   error
	delegate                     *Conn
}

// The adapter borrows the transport. SSLClientSocketImpl closes it even
// when Init fails before the BIO is installed.
func newSocketBIOAdapter(socket *base.HostStream, delegate *Conn) *socketBIOAdapter {
	a := &socketBIOAdapter{socket: socket, delegate: delegate}
	a.readCallback = a.readComplete
	a.writeCallback = a.writeComplete
	a.readIfReadyCallback = a.onSocketReadIfReadyComplete
	return a
}

func (a *socketBIOAdapter) hasPendingReadData() bool { return a.readResult > 0 }

// BIORead. Buffered reads and socket read errors take precedence over a
// delayed write failure. Never wait for another read to report that failure.
func (a *socketBIOAdapter) bioRead(out, storage []byte) (int, error) {
	if len(out) == 0 && len(storage) == 0 {
		return 0, nil
	}
	if a.writeError != nil && a.writeError != base.ERR_IO_PENDING && a.readResult <= 0 && !a.hasReadError() {
		// Reporting a write-side EOF as a net error preserves partial TLS input.
		if a.writeError == io.EOF || a.writeError == io.ErrUnexpectedEOF {
			return 0, base.ERR_CONNECTION_CLOSED
		}
		return 0, a.writeError
	}

	if a.readResult == 0 && a.readError == nil {
		if storage == nil {
			storage = freeSocketBuffers.Get().(*socketBuffer)[:]
		}
		a.readBuffer = storage
		a.readResult = int(base.ERR_IO_PENDING)
		n, result := a.socket.ReadIfReady(a.readBuffer, a.readIfReadyCallback)
		if result == base.ERR_IO_PENDING {
			a.releaseReadBuffer()
		}
		if result == base.ERR_READ_IF_READY_NOT_IMPLEMENTED {
			n, result = a.socket.ReadAsync(a.readBuffer, a.readCallback)
		}
		if result != base.ERR_IO_PENDING {
			a.handleSocketReadResult(n, result)
		}
	}
	if a.readResult == int(base.ERR_IO_PENDING) {
		return 0, bssl.ErrWantRead
	}
	if a.readError != nil {
		return 0, a.readError
	}

	readData := a.readBuffer[a.readOffset:a.readResult]
	n := copy(out, readData)
	a.readOffset += n
	if a.readOffset == a.readResult {
		a.releaseReadBuffer()
		a.readOffset, a.readResult = 0, 0
	}
	return n, nil
}

func (a *socketBIOAdapter) handleSocketReadResult(n int, err error) {
	if n == 0 && err == nil {
		err = io.EOF
	}
	a.readResult, a.readError = n, err
	if a.readResult == 0 {
		a.releaseReadBuffer()
	}
}

func (a *socketBIOAdapter) onSocketReadComplete(n int, err error) {
	a.handleSocketReadResult(n, err)
	a.delegate.onReadReady()
}

func (a *socketBIOAdapter) onSocketReadIfReadyComplete(err error) {
	if a.delegate.disconnected {
		return
	}
	// A nil result here is readiness, not a zero-byte read.
	a.readResult, a.readError = 0, err
	a.delegate.onReadReady()
}

// BIOWrite takes ownership of the ciphertext it can fit. A successful
// return acknowledges the copy, even if SocketWrite finds a socket error.
func (a *socketBIOAdapter) Write(in []byte) (int, error) {
	if len(in) == 0 {
		return 0, nil
	}
	if a.writeError != nil && a.writeError != base.ERR_IO_PENDING {
		return 0, a.writeError
	}
	if a.writeBuffer == nil {
		a.writeBuffer = freeSocketBuffers.Get().(*socketBuffer)
	}
	if a.writeBufferUsed == len(a.writeBuffer) {
		return 0, bssl.ErrWantWrite
	}
	bytesCopied := 0
	remainingCapacity := len(a.writeBuffer) - a.writeOffset
	if a.writeBufferUsed < remainingCapacity {
		chunk := copy(a.writeBuffer[a.writeOffset+a.writeBufferUsed:], in)
		in = in[chunk:]
		bytesCopied += chunk
		a.writeBufferUsed += chunk
	}
	if len(in) > 0 && a.writeBufferUsed < len(a.writeBuffer) {
		writeOffset := a.writeBufferUsed - remainingCapacity
		chunk := copy(a.writeBuffer[writeOffset:a.writeOffset], in)
		bytesCopied += chunk
		a.writeBufferUsed += chunk
	}

	a.socketWrite()

	if a.writeError != nil && a.writeError != base.ERR_IO_PENDING && a.readResult == int(base.ERR_IO_PENDING) {
		// Defer synchronous write errors until BIOWrite has returned.
		a.delegate.context.Runner.PostTask(a.callOnReadReady)
	}
	return bytesCopied, nil
}

func (a *socketBIOAdapter) socketWrite() {
	for a.writeError == nil && a.writeBufferUsed > 0 {
		writeSize := a.writeBufferUsed
		if remaining := len(a.writeBuffer) - a.writeOffset; writeSize > remaining {
			writeSize = remaining
		}
		end := a.writeOffset + writeSize

		a.writeError = base.ERR_IO_PENDING
		n, err := a.socket.WriteAsync(a.writeBuffer[a.writeOffset:end:end], a.writeCallback)
		if err != base.ERR_IO_PENDING {
			a.handleSocketWriteResult(n, err)
		}
	}
}

func (a *socketBIOAdapter) handleSocketWriteResult(n int, err error) {
	if err != nil {
		a.writeError = err
		a.discardWriteBuffer()
		return
	}

	a.writeOffset += n
	a.writeBufferUsed -= n
	if a.writeOffset == len(a.writeBuffer) {
		a.writeOffset = 0
	}
	a.writeError = nil
	if a.writeBufferUsed == 0 {
		a.discardWriteBuffer()
	}
}

func (a *socketBIOAdapter) onSocketWriteComplete(n int, err error) {
	wasFull := a.writeBufferUsed == len(a.writeBuffer)
	a.handleSocketWriteResult(n, err)
	a.socketWrite()
	if wasFull {
		a.delegate.onWriteReady()
		if a.delegate.disconnected {
			return
		}
	}
	// SocketWrite may have failed on a later chunk. Only the result
	// that triggered this callback can signal read readiness here.
	if err != nil && a.readResult == int(base.ERR_IO_PENDING) {
		a.delegate.onReadReady()
	}
}

func (a *socketBIOAdapter) callOnReadReady() {
	c := a.delegate
	if !c.disconnected && a.readResult == int(base.ERR_IO_PENDING) {
		c.onReadReady()
	}
}

// BIOReadWrapper. The TLS transport owns no read storage.
func (a *socketBIOAdapter) Read(out []byte) (int, error) {
	return a.bioRead(out, nil)
}

func (a *socketBIOAdapter) discardBuffers() {
	if a.readResult != int(base.ERR_IO_PENDING) {
		a.releaseReadBuffer()
		a.readOffset, a.readResult = 0, 0
	}
	if a.writeError != base.ERR_IO_PENDING {
		a.discardWriteBuffer()
	}
}
