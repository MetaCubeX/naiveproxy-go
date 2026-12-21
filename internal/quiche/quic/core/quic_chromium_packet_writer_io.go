// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go I/O for net/quic/quic_chromium_packet_writer.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"net"
	"sync"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
)

// QuicSessionPool::ConfigureSocket requests space for 20 outgoing
// packets. Use the same bound for the Go worker. Each packet is still
// a separate net.Conn.Write, including for a wrapped connection.
const maxPacketsPerBatch = 20

type writeBatch struct {
	data        [maxPacketsPerBatch][maxOutgoingPacketSize]byte
	sizes       [maxPacketsPerBatch]int
	next, count int
}

var writeBatches = sync.Pool{New: func() any { return new(writeBatch) }}

func (b *writeBatch) packet(i int) []byte {
	return b.data[i][:b.sizes[i]]
}

// net.Conn.Write can block. Its single worker models Chromium's
// ERR_IO_PENDING completion without a goroutine per datagram.
func newChromiumPacketWriter(udp net.Conn, runner *chromium.SingleThreadTaskRunner, wake func()) *chromiumPacketWriter {
	w := &chromiumPacketWriter{runner: runner, pending: make(chan []byte, 1), completed: make(chan datagramWrite, 1)}
	go w.writePackets(udp, wake)
	return w
}

// Reserve one last slot for the packet still owned by ScopedPacketFlusher.
func (w *chromiumPacketWriter) canBatchPacket() bool {
	return w.batch == nil || w.batch.count+1 < maxPacketsPerBatch
}

func (w *chromiumPacketWriter) appendPacket(packet []byte) {
	if w.batch == nil {
		w.batch = writeBatches.Get().(*writeBatch)
	}
	b := w.batch
	b.sizes[b.count] = len(packet)
	copy(b.packet(b.count), packet)
	b.count++
}

// STREAM and CRYPTO writes can produce several datagrams synchronously.
// Never wait for new data to fill a batch.
func (w *chromiumPacketWriter) submitPacket(packet []byte, continuing bool) bool {
	if len(packet) != 0 {
		if w.batch == nil && !continuing {
			w.writePacket(packet)
			return false
		}
		w.appendPacket(packet)
		if continuing && w.batch.count < maxPacketsPerBatch {
			return true
		}
	}
	if w.batch != nil {
		w.writePacket(w.batch.packet(0))
	}
	return false
}

func (w *chromiumPacketWriter) releaseBatch() {
	if b := w.batch; b != nil {
		b.next, b.count = 0, 0
		w.batch = nil
		writeBatches.Put(b)
	}
}

// The pending channel hands the worker an immutable sequence. Stop at
// the first failed write. The network sequence owns retries and timers.
func (w *chromiumPacketWriter) writePackets(udp net.Conn, wake func()) {
	defer close(w.completed)
	for packet := range w.pending {
		result := writePacketToSocketImpl(udp, packet)
		if b := w.batch; b != nil {
			for i := b.next + 1; result.err == nil && i < b.count; i++ {
				result = writePacketToSocketImpl(udp, b.packet(i))
				result.sent = i - b.next
			}
		}
		w.completed <- result
		wake()
	}
}
