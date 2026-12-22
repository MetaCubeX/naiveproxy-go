// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_packet_reader.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"net"
	"sync"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

const (
	yieldAfterPacketsRead = 32
	yieldAfterDuration    = 2 * time.Millisecond
)

// QuicUseReadMultiple is disabled. StartReading takes one datagram at a
// time and keeps its buffer until the visitor returns.
type chromiumPacketReader struct {
	socket         net.Conn
	visitor        *Session
	closeOnce      sync.Once
	readPending    bool
	stopped        bool
	numPacketsRead int32
	yieldAfter     time.Time
	completed      chan datagramRead
	resume         chan struct{}
}

func newChromiumPacketReader(socket net.Conn, visitor *Session) *chromiumPacketReader {
	return &chromiumPacketReader{socket: socket, visitor: visitor}
}

func (r *chromiumPacketReader) startReading() {
	if r.stopped || r.readPending {
		return
	}
	for {
		if r.numPacketsRead == 0 {
			r.yieldAfter = r.visitor.clock.now().Add(yieldAfterDuration)
		}
		r.readPending = true
		if !r.read() {
			r.numPacketsRead = 0
			return
		}
		if r.shouldYield() {
			// Leave the result queued for OnReadComplete on the next turn.
			r.visitor.signal()
			return
		}
		if !r.processReadResult(<-r.completed) {
			return
		}
	}
}

// The shutdown timer can interrupt a blocked write. The normal teardown
// joins the same Close before notifying the writer that its socket is gone.
func (r *chromiumPacketReader) closeSocket() {
	r.closeOnce.Do(func() { r.socket.Close() })
}

func (r *chromiumPacketReader) processReadResult(d datagramRead) bool {
	r.readPending = false
	defer d.release()
	if r.stopped {
		return false
	}
	if d.n == 0 && d.err == nil {
		return true
	}
	if d.n > len(d.packet) || d.err != nil && base.MapSystemError(d.err) == base.ERR_MSG_TOO_BIG {
		return true
	}
	if d.n <= 0 {
		return r.visitor.onReadError(d.err, r)
	}
	return r.visitor.onPacket(r, d.packet[:d.n], r.visitor.clock.now()) && !r.stopped
}

func (r *chromiumPacketReader) shouldYield() bool {
	r.numPacketsRead++
	if r.numPacketsRead > yieldAfterPacketsRead || r.visitor.clock.now().After(r.yieldAfter) {
		r.numPacketsRead = 0
		return true
	}
	return false
}

func (r *chromiumPacketReader) onReadComplete(d datagramRead) {
	if r.processReadResult(d) && r.visitor.connected() {
		r.startReading()
	}
}
