// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go I/O for net/quic/quic_chromium_packet_reader.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"sync"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

type readBuffer [maxIncomingPacketSize + 1]byte

var readBuffers = sync.Pool{New: func() any { return new(readBuffer) }}

func (d datagramRead) release() {
	if d.packet != nil {
		readBuffers.Put(d.packet)
	}
}

// Chromium can synchronously read a burst of datagrams before yielding.
// Let one blocking Go reader supply up to one such burst.
func (r *chromiumPacketReader) startReadLoop(wake func()) {
	if r.completed != nil {
		return
	}
	r.completed = make(chan datagramRead, yieldAfterPacketsRead)
	r.resume = make(chan struct{}, yieldAfterPacketsRead)
	for i := 1; i < yieldAfterPacketsRead; i++ {
		r.resume <- struct{}{}
	}
	go r.readPackets(wake)
	r.startReading(time.Now())
}

// Each token reserves a completion slot until the visitor returns and
// StartReading permits the next Read. Only the sequence visits packets.
func (r *chromiumPacketReader) readPackets(wake func()) {
	defer close(r.completed)
	for range r.resume {
		d := datagramRead{packet: readBuffers.Get().(*readBuffer)}
		d.n, d.err = r.socket.Read(d.packet[:])
		r.completed <- d
		if wake != nil {
			wake()
		}
		if d.err != nil && base.MapSystemError(d.err) != base.ERR_MSG_TOO_BIG {
			return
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
		for d := range r.completed {
			d.release()
		}
	}
}
