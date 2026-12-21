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
	n      int
	err    error
	packet *readBuffer
}

// QuicUseReadMultiple is disabled. StartReading takes one datagram at a
// time and keeps its buffer until the visitor returns.
type chromiumPacketReader struct {
	socket         net.Conn
	closeOnce      sync.Once
	readPending    bool
	stopped        bool
	numPacketsRead int32
	yieldAfter     time.Time
	completed      chan datagramRead
	resume         chan struct{}
}

func newChromiumPacketReader(socket net.Conn) *chromiumPacketReader {
	return &chromiumPacketReader{socket: socket}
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

// StartReading calls ShouldYield only for synchronous reads. Once the
// socket has returned ERR_IO_PENDING the deadline no longer applies.
// OnReadComplete starts the next burst with a fresh deadline.
func (r *chromiumPacketReader) readIfReady(now time.Time) (datagramRead, bool) {
	select {
	case d, ok := <-r.completed:
		if !ok {
			return datagramRead{}, false
		}
		if !r.yieldAfter.IsZero() {
			r.shouldYield(now)
		}
		return d, true
	default:
		r.numPacketsRead = 0
		r.yieldAfter = time.Time{}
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
		return s.onReadError(d.err, r)
	}
	// A Go read may return both bytes and a terminal error. Complete
	// delivery using the timestamp from dispatch before reporting it.
	if !s.onPacket(r, d.packet[:d.n], now) || r.stopped {
		return false
	}
	if d.err != nil {
		return s.onReadError(d.err, r)
	}
	return true
}

func (r *chromiumPacketReader) onReadComplete(s *Session, d datagramRead, now time.Time) {
	if r.processReadResult(s, d, now) && s.err == nil {
		r.startReading(time.Now())
	}
}
