// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go I/O for net/quic/quic_chromium_packet_writer.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"io"
	"net"
	"sync"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
)

type datagramWrite struct {
	n    int
	err  error
	sent int // Successful datagrams preceding this result.
}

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

// The connection owns its writer before session initialization. Start the
// blocking worker only once the session takes responsibility for the socket.
func newChromiumPacketWriter(runner *chromium.SingleThreadTaskRunner) *chromiumPacketWriter {
	return &chromiumPacketWriter{runner: runner, pending: make(chan []byte, 1), completed: make(chan datagramWrite, 1)}
}

func writePacketToSocketImpl(udp net.Conn, packet []byte) datagramWrite {
	n, err := udp.Write(packet)
	if err == nil && n != len(packet) {
		err = io.ErrShortWrite
	}
	return datagramWrite{n: n, err: err}
}

// A full batch still accepts ACKs and probes through buffered_packets_.
// For ordinary data, reserve the current datagram if the next packet
// cannot coalesce with it. The inline buffer holds only the first packet.
func (w *chromiumPacketWriter) canBufferPacket(reserveDatagram bool) bool {
	if w.batch == nil {
		return true
	}
	if reserveDatagram {
		return w.batch.count+1 < maxPacketsPerBatch
	}
	return w.batch.count < maxPacketsPerBatch
}

// GetNextWriteLocation borrows an uncommitted slot. WritePacket commits
// it, or copies a previously queued packet into the same location.
func (w *chromiumPacketWriter) getNextWriteLocation(size int) []byte {
	if w.isWriteBlocked() || size > len(w.buffer) {
		return nil
	}
	if w.buffered != 0 {
		b := writeBatches.Get().(*writeBatch)
		b.sizes[0] = copy(b.data[0][:], w.buffer[:w.buffered])
		b.count = 1
		w.batch = b
		w.buffered = 0
	}
	if b := w.batch; b != nil {
		if b.count == maxPacketsPerBatch {
			return nil
		}
		return b.data[b.count][:size]
	}
	return w.buffer[:size]
}

// Flush submits all accepted datagrams. The worker borrows their storage
// until OnWriteComplete, including when the socket blocks or needs a retry.
func (w *chromiumPacketWriter) flush() writeStatus {
	if w.isWriteBlocked() {
		return writeStatusBlocked
	}
	if w.batch != nil {
		w.packet = w.batch.packet(0)
	} else if w.buffered != 0 {
		w.packet = w.buffer[:w.buffered]
		w.buffered = 0
	} else {
		return writeStatusOK
	}
	w.pending <- w.packet
	return writeStatusBlockedDataBuffered
}

// Each datagram has its own retry budget. Keep the failed ciphertext
// and its unsent successors in order after a partial batch.
func (w *chromiumPacketWriter) takeCompletedPacket(result datagramWrite) []byte {
	packet := w.packet
	w.packet = nil
	if result.err != nil && result.sent != 0 {
		w.batch.next += result.sent
		w.retryCount = 0
		packet = w.batch.packet(w.batch.next)
	}
	return packet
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

// Wait off sequence only for the batch submitted at teardown. An earlier
// blocked write or a scheduled retry is cancelled by closing the socket.
func (w *chromiumPacketWriter) finishWrite(udp net.Conn) {
	if w.finalWrite {
		_ = udp.SetWriteDeadline(time.Now().Add(150 * time.Millisecond))
		<-w.completed
	}
}

// Called only after closing the connection, which cancels a blocked Write.
func (w *chromiumPacketWriter) onSocketClosed() {
	close(w.pending)
	for range w.completed {
	}
	w.packet = nil
	w.releaseBatch()
}
