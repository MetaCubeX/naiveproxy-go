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

// A packet scope borrows the writer's scratch space until Flush. One
// datagram needs no batch allocation. Only requesting another write
// location moves the preceding ciphertext out of the scratch space.
type packetFlusher struct {
	now         time.Time
	batchWriter *chromiumPacketWriter
	blocked     bool
	buffer      []byte
	packet      []byte
}

// The last complete datagram still occupies the borrowed scratch buffer.
func (f *packetFlusher) remainingSlots() int {
	slots := 1
	if w := f.batchWriter; w != nil {
		slots = maxPacketsPerBatch
		if w.batch != nil {
			slots -= w.batch.count
		}
	}
	if f.packet != nil {
		slots--
	}
	return slots
}

// A second packet of the same level needs a new datagram. Once the
// writer has refused it, restoring the previous encryption level must
// not signal write readiness before this batch has been submitted.
func (f *packetFlusher) isWriteBlocked(c *coalescedPacket, level encryptionLevel) bool {
	slots := f.remainingSlots()
	if slots == 0 || slots == 1 && c.containsPacketOfEncryptionLevel(level) {
		f.blocked = true
	}
	return f.blocked
}

func (f *packetFlusher) getNextWriteLocation(size int) []byte {
	if len(f.buffer) < size {
		return nil
	}
	if f.packet != nil {
		if f.remainingSlots() == 0 {
			return nil
		}
		f.batchWriter.appendPacket(f.packet)
		f.packet = nil
	}
	return f.buffer[:size]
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

// Submit everything serialized by the outer flusher, even if pacing
// stopped it before the last slot. Never wait for more data to fill a batch.
func (w *chromiumPacketWriter) submitPacket(packet []byte) {
	if w.batch != nil {
		if len(packet) != 0 {
			w.appendPacket(packet)
		}
		packet = w.batch.packet(0)
	}
	if len(packet) != 0 {
		w.writePacket(packet)
	}
}

// Each datagram has its own retry budget. Keep the failed ciphertext
// and its unsent successors in order after a partial batch.
func (w *chromiumPacketWriter) advanceBatch(sent int) []byte {
	w.batch.next += sent
	w.retryCount = 0
	return w.batch.packet(w.batch.next)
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

// writeClosingPackets drains the last borrowed buffer before submitting
// close packets. The session watchdog covers transports without deadlines.
func (w *chromiumPacketWriter) writeClosingPackets(udp net.Conn, datagrams [][]byte) {
	if len(datagrams) == 0 {
		return
	}
	_ = udp.SetWriteDeadline(time.Now().Add(150 * time.Millisecond))
	if w.isWriteBlocked() {
		if result := <-w.completed; result.err != nil || w.onWriteComplete(result) != nil {
			return
		}
	}
	for _, packet := range datagrams {
		if err := w.writePacketToSocket(udp, packet); err != nil || w.isWriteBlocked() {
			return
		}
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

func writePacketToSocketImpl(udp net.Conn, packet []byte) datagramWrite {
	n, err := udp.Write(packet)
	if err == nil && n != len(packet) {
		err = io.ErrShortWrite
	}
	return datagramWrite{n: n, err: err}
}
