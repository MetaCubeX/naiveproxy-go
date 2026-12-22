// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go transport bindings for net/socket/socket_bio_adapter.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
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

// Full-sized buffers come from the pool. The idle probe lends its
// single byte to the same BIO until consumed or canceled.
func (a *socketBIOAdapter) releaseReadBuffer() {
	if len(a.readBuffer) == defaultOpenSSLBufferSize {
		releaseSocketBuffer((*socketBuffer)(a.readBuffer))
	}
	a.readBuffer = nil
}

func (a *socketBIOAdapter) discardWriteBuffer() {
	if a.writeBuffer != nil {
		releaseSocketBuffer(a.writeBuffer)
		a.writeBuffer = nil
	}
	a.writeOffset, a.writeBufferUsed = 0, 0
}

// Transport errors may follow bytes still held by the BIO.
func (a *socketBIOAdapter) hasReadError() bool {
	return a.readError != nil || a.socket.HasPendingReadError()
}

// An ordinary net.Conn only exposes errors observed by the transport and BIO.
func (a *socketBIOAdapter) isConnected() bool {
	if socket, ok := a.socket.Conn.(interface{ IsConnected() bool }); ok {
		return socket.IsConnected()
	}
	return !a.hasReadError() && (a.writeError == nil || a.writeError == base.ERR_IO_PENDING)
}

func (a *socketBIOAdapter) isConnectedAndIdle() bool {
	if _, ok := a.socket.Conn.(interface{ IsConnectedAndIdle() bool }); ok {
		return a.socket.IsConnectedAndIdle()
	}
	// Do not inspect a bufio.Reader while a blocking Read owns it.
	return a.isConnected() && (a.readResult == int(base.ERR_IO_PENDING) || a.socket.BufferedInput() == 0)
}

// A pending worker owns the ciphertext until it posts its completion.
// After Disconnect only return the borrowed buffers, as a C++ weak
// callback would have been invalidated.
func (a *socketBIOAdapter) readComplete(n int, err error) {
	if a.delegate.disconnected {
		a.releaseReadBuffer()
		a.readResult = 0
		return
	}
	a.onSocketReadComplete(n, err)
}

func (a *socketBIOAdapter) writeComplete(n int, err error) {
	if a.delegate.disconnected {
		a.writeError = nil
		a.discardWriteBuffer()
		return
	}
	a.onSocketWriteComplete(n, err)
	if !a.delegate.disconnected && a.writeBufferUsed == 0 {
		a.delegate.onWriteDrained()
	}
}
