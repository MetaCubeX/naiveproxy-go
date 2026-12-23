// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go I/O for net/quic/quic_chromium_packet_reader.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"sync"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

type datagramRead struct {
	n      int
	err    error
	packet *readBuffer
}

// Chromium allows kReadBufferSize bytes. Read one more because net.Conn
// can return a full buffer without reporting that a datagram was truncated.
const readBufferSize = maxIncomingPacketSize + 1

type readBuffer [readBufferSize + 1]byte

var readBuffers = sync.Pool{New: func() any { return new(readBuffer) }}

func (d datagramRead) release() {
	if d.packet != nil {
		readBuffers.Put(d.packet)
	}
}

// readMultiple gives the worker another slot. Only the sequence receives
// from completed until it retires this reader. A synchronous result can
// therefore stay queued across a yield.
func (r *chromiumPacketReader) readMultiple() bool {
	if r.resume == nil {
		r.completed = make(chan datagramRead, yieldAfterPacketsRead)
		r.resume = make(chan struct{}, yieldAfterPacketsRead)
		for i := 0; i < yieldAfterPacketsRead; i++ {
			r.resume <- struct{}{}
		}
		go r.readPackets()
		return false
	}
	r.resume <- struct{}{}
	return len(r.completed) != 0
}

func (r *chromiumPacketReader) readIfReady() (datagramRead, bool) {
	select {
	case d, ok := <-r.completed:
		return d, ok
	default:
		return datagramRead{}, false
	}
}

// Each token reserves a completion slot until the visitor returns and
// StartReading permits the next Read. Only the sequence visits packets.
func (r *chromiumPacketReader) readPackets() {
	defer close(r.completed)
	for range r.resume {
		d := datagramRead{packet: readBuffers.Get().(*readBuffer)}
		d.n, d.err = r.socket.Read(d.packet[:])
		if d.n > readBufferSize && base.MapSystemError(d.err) != base.ERR_MSG_TOO_BIG {
			d.err = base.ERR_MSG_TOO_BIG
		} else if d.err != nil && d.n > 0 && base.MapSystemError(d.err) != base.ERR_MSG_TOO_BIG {
			// Deliver a final datagram and its error as separate socket
			// results. A truncated datagram stays with ERR_MSG_TOO_BIG.
			r.completed <- datagramRead{packet: d.packet, n: d.n}
			r.visitor.signal()
			if _, ok := <-r.resume; !ok {
				return
			}
			d = datagramRead{err: d.err}
		}
		r.completed <- d
		r.visitor.signal()
		if d.err != nil {
			return
		}
	}
}

// The socket is already closed. Invalidate a nested OnReadMultipleComplete before
// joining its worker, including a path discarded while visiting a packet.
func (r *chromiumPacketReader) stopReading() {
	r.stopped = true
	r.join()
}

func (r *chromiumPacketReader) join() {
	if r.completed != nil {
		close(r.resume)
		for d := range r.completed {
			d.release()
		}
	}
}
