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

type datagramRead struct {
	n   int
	err error
}

// QuicUseReadMultiple is disabled. There is one pending Read and one
// buffer. Do not start another Read until ProcessReadResult has returned
// and the protocol loop has finished the visitor's response.
type chromiumPacketReader struct {
	socket         net.Conn
	closeOnce      sync.Once
	readPending    bool
	stopped        bool
	numPacketsRead int32
	yieldAfter     time.Time
	buffer         [maxIncomingPacketSize + 1]byte
	completed      chan datagramRead
	resume         chan struct{}
}

func newChromiumPacketReader(socket net.Conn) *chromiumPacketReader {
	return &chromiumPacketReader{socket: socket}
}

// The session owns the reader before StartReading. Delay the Go worker
// until the first read so a failed Initialize has no I/O to cancel.
func (r *chromiumPacketReader) startReadLoop(wake func()) {
	if r.completed != nil {
		return
	}
	r.completed = make(chan datagramRead, 1)
	r.resume = make(chan struct{}, 1)
	go r.readPackets(wake)
	r.startReading(time.Now())
}

// Only StartReading can post a read, and it waits for the previous
// completion. The one-slot channel also accepts a final result at shutdown.
func (r *chromiumPacketReader) readPackets(wake func()) {
	defer close(r.completed)
	for range r.resume {
		n, err := r.socket.Read(r.buffer[:])
		r.completed <- datagramRead{n, err}
		if wake != nil {
			wake()
		}
	}
}

// The socket is already closed. Invalidate a nested OnReadComplete before
// joining its worker, including a path discarded while visiting a packet.
func (r *chromiumPacketReader) stopReading() {
	r.stopped = true
	r.join()
}

func (r *chromiumPacketReader) join() {
	if r.completed != nil {
		close(r.resume)
		for range r.completed {
		}
	}
}

func (r *chromiumPacketReader) startReading(now time.Time) {
	if r.stopped || r.readPending {
		return
	}
	if r.numPacketsRead == 0 {
		r.yieldAfter = now.Add(yieldAfterDuration)
	}
	r.readPending = true
	r.resume <- struct{}{}
}

// Only a completion already available to the protocol loop counts as
// synchronous. Waiting for a read completion already yields the thread.
// A zero packet count makes the session post the next OnReadComplete.
func (r *chromiumPacketReader) readIfReady(now time.Time) (datagramRead, bool) {
	select {
	case d := <-r.completed:
		r.shouldYield(now)
		return d, true
	default:
		r.numPacketsRead = 0
		return datagramRead{}, false
	}
}

func (r *chromiumPacketReader) shouldYield(now time.Time) bool {
	r.numPacketsRead++
	if r.numPacketsRead > yieldAfterPacketsRead || now.After(r.yieldAfter) {
		r.numPacketsRead = 0
		return true
	}
	return false
}

// The shutdown timer can interrupt a blocked write. The normal teardown
// joins the same Close before notifying the writer that its socket is gone.
func (r *chromiumPacketReader) closeSocket() {
	r.closeOnce.Do(func() { r.socket.Close() })
}

func (r *chromiumPacketReader) processReadResult(s *Session, d datagramRead, now time.Time) bool {
	r.readPending = false
	if d.n == 0 && d.err == nil {
		return true
	}
	if d.n > len(r.buffer) || d.err != nil && base.MapSystemError(d.err) == base.ERR_MSG_TOO_BIG {
		return true
	}
	if d.n <= 0 {
		return s.onReadError(d.err, r)
	}
	// A Go read may return both bytes and a terminal error. Complete
	// delivery using the timestamp from dispatch before reporting it.
	if !s.onChromiumPacket(r.buffer[:d.n], now) || r.stopped {
		return false
	}
	if d.err != nil {
		return s.onReadError(d.err, r)
	}
	return true
}

func (r *chromiumPacketReader) onReadComplete(s *Session, d datagramRead, now time.Time) {
	if s.migration != nil {
		s.migration.receiving = r
	}
	if r.processReadResult(s, d, now) && s.err == nil {
		r.startReading(time.Now())
	}
	if s.migration != nil {
		s.migration.receiving = nil
	}
}
