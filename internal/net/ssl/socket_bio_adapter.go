// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/socket_bio_adapter.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"io"
	"net"
	"os"
	"time"

	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

const defaultOpenSSLBufferSize = 17 * 1024

// The owner serializes BIO calls and completions on its socket sequence
// (Conn.mu). The host may block on Read and Write independently. Neither
// operation holds that lock or refers to application buffers.
type socketBIOAdapter struct {
	net.Conn

	readBuffer             *socketBuffer
	readOffset, readResult int
	reading                bool
	readErr                error

	writeBuffer            *socketBuffer
	writeOffset, writeUsed int
	writing                bool
	writeErr               error
	owner                  *Conn

	readDeadline, writeDeadline time.Time
	readEpoch, writeEpoch       uint64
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
func (a *socketBIOAdapter) Read(out []byte) (int, error) {
	if len(out) == 0 {
		return 0, nil
	}
	if a.writeInterruptsRead(a.writeErr) && a.readResult == 0 && a.readErr == nil {
		// Reporting a write-side EOF as a net error preserves partial TLS input.
		if a.writeErr == io.EOF || a.writeErr == io.ErrUnexpectedEOF {
			return 0, base.ERR_CONNECTION_CLOSED
		}
		return 0, a.writeErr
	}

	if a.readResult == 0 && a.readErr == nil {
		if deadlineReached(a.readDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		if !a.reading {
			a.socketRead(defaultOpenSSLBufferSize)
		}
	}
	if a.readResult == 0 {
		if a.readErr != nil {
			return 0, a.readErr
		}
		return 0, bssl.ErrWantRead
	}

	readData := a.readBuffer[a.readOffset:a.readResult]
	n := copy(out, readData)
	a.readOffset += n
	if a.readOffset == a.readResult {
		a.discardReadBuffer()
	}
	return n, nil
}

// BIORead also supplies the single-byte transport check for a parked tunnel.
func (a *socketBIOAdapter) socketRead(size int) {
	buf := freeSocketBuffers.Get().(*socketBuffer)
	epoch := a.readEpoch
	a.reading = true

	n, err := a.readIfReady(buf[:size:size], epoch)
	if err == bssl.ErrWantRead {
		releaseSocketBuffer(buf)
		return
	}
	if err == base.ERR_READ_IF_READY_NOT_IMPLEMENTED {
		n, err = a.read(buf, size, epoch)
	}
	if err != bssl.ErrWantRead {
		a.handleSocketReadResult(buf, size, epoch, n, err)
	}
}

func (a *socketBIOAdapter) handleSocketReadResult(buf *socketBuffer, size int, epoch uint64, n int, err error) {
	a.reading = false
	if n < 0 || n > size {
		n, err = 0, io.ErrUnexpectedEOF
	}
	if n == 0 && err == nil {
		err = io.EOF
	}
	// A completion may race a deadline extension. Keep any bytes returned,
	// but do not carry the previous deadline into the next operation.
	if epoch != a.readEpoch && isTimeout(err) && !deadlineReached(a.readDeadline) {
		err = nil
	}
	a.readErr = err
	if n > 0 {
		a.readBuffer, a.readResult = buf, n
	} else {
		releaseSocketBuffer(buf)
	}
}

func (a *socketBIOAdapter) onSocketReadComplete(buf *socketBuffer, size int, epoch uint64, n int, err error) {
	c := a.owner
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		releaseSocketBuffer(buf)
		return
	}
	a.handleSocketReadResult(buf, size, epoch, n, err)
	c.onReadReady()
}

func (a *socketBIOAdapter) onSocketReadIfReadyComplete(epoch uint64, err error) {
	c := a.owner
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	a.reading = false
	if epoch == a.readEpoch || !isTimeout(err) || deadlineReached(a.readDeadline) {
		a.readErr = err
	}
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
	if deadlineReached(a.writeDeadline) {
		return 0, os.ErrDeadlineExceeded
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

	if a.writeInterruptsRead(a.writeErr) && a.reading {
		// Defer synchronous write errors until BIOWrite has returned.
		a.owner.postTask(a.callOnReadReady)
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
		epoch := a.writeEpoch
		a.writing = true
		n, err := a.write(a.writeBuffer[a.writeOffset:end:end], epoch)
		if err != bssl.ErrWantWrite {
			a.handleSocketWriteResult(writeSize, epoch, n, err)
		}
	}
}

func (a *socketBIOAdapter) handleSocketWriteResult(size int, epoch uint64, n int, err error) {
	a.writing = false
	if n < 0 || n > size || n == 0 && err == nil {
		n, err = 0, io.ErrShortWrite
	}
	if err != nil && !isTimeout(err) {
		a.writeErr = err
		a.discardWriteBuffer()
		return
	}

	a.writeOffset += n
	a.writeUsed -= n
	if a.writeOffset == len(a.writeBuffer) {
		a.writeOffset = 0
	}
	// A timeout may accompany a short write. Preserve its unwritten suffix
	// for the next deadline, unlike a permanent transport error.
	if err != nil && epoch != a.writeEpoch && !deadlineReached(a.writeDeadline) {
		err = nil
	}
	a.writeErr = err
	if a.writeUsed == 0 {
		a.discardWriteBuffer()
	}
}

func (a *socketBIOAdapter) onSocketWriteComplete(size int, epoch uint64, n int, err error) {
	c := a.owner
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		a.writing = false
		a.discardWriteBuffer()
		return
	}
	wasFull := a.writeUsed == len(a.writeBuffer)
	a.handleSocketWriteResult(size, epoch, n, err)
	result := a.writeErr // SocketWrite may fail synchronously on the next chunk.
	a.socketWrite()
	if c.alertPending {
		if a.writeUsed == 0 || a.writeErr != nil {
			c.alertPending = false
			c.changed.Broadcast()
			c.doConnectCallback(c.connectErr)
		}
		return
	}
	if wasFull {
		c.onWriteReady()
		if c.closed {
			return
		}
	} else {
		a.completeCloseWrite()
	}

	if a.writeInterruptsRead(result) && a.reading {
		c.onReadReady()
	}
}

func (a *socketBIOAdapter) callOnReadReady() {
	c := a.owner
	c.mu.Lock()
	defer c.mu.Unlock()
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
