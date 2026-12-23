// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_packet_reader.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"net"
	"sync"
	"time"
)

const (
	yieldAfterPacketsRead = 32
	yieldAfterDuration    = 2 * time.Millisecond
)

// Naive enables QuicUseReadMultiple in naive_proxy_bin.cc. As in
// ReadMultipleEmulator, a socket Read delivers a one-datagram batch.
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
		if !r.readMultiple() {
			r.numPacketsRead = 0
			return
		}
		if !r.processReadMultipleResult(<-r.completed) {
			return
		}
	}
}

// The shutdown timer can interrupt a blocked write. The normal teardown
// joins the same Close before notifying the writer that its socket is gone.
func (r *chromiumPacketReader) closeSocket() {
	r.closeOnce.Do(func() { r.socket.Close() })
}

func (r *chromiumPacketReader) shouldYield() bool {
	r.numPacketsRead++
	if r.numPacketsRead > yieldAfterPacketsRead || r.visitor.clock.now().After(r.yieldAfter) {
		r.numPacketsRead = 0
		return true
	}
	return false
}

func (r *chromiumPacketReader) onReadMultipleComplete(d datagramRead) {
	if r.processReadMultipleResult(d) && r.visitor.connected() {
		r.startReading()
	}
}

func (r *chromiumPacketReader) processReadMultipleResult(d datagramRead) bool {
	defer d.release()
	if r.stopped {
		return false
	}
	if d.err != nil {
		r.readPending = false
		r.visitor.onReadError(d.err, r)
		return false
	}
	return r.processPendingPackets(d)
}

func (r *chromiumPacketReader) processPendingPackets(d datagramRead) bool {
	if r.numPacketsRead == 0 {
		r.yieldAfter = r.visitor.clock.now().Add(yieldAfterDuration)
	}
	if !r.processSingleDatagram(d) {
		return false
	}
	if r.shouldYield() {
		// This batch is empty now. Keep readPending set until the next
		// pump, which also gives other sockets a turn during migration.
		if r.readMultiple() {
			r.visitor.signal()
		}
		return false
	}
	r.readPending = false
	return true
}

func (r *chromiumPacketReader) processSingleDatagram(d datagramRead) bool {
	if d.n == 0 {
		return true
	}
	return r.visitor.onPacket(r, d.packet[:d.n], r.visitor.clock.now()) && !r.stopped
}
