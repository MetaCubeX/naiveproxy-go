// Copyright (c) 2019 The Chromium Authors. All rights reserved.
// Copyright 2013 The Chromium Authors
// Use of this source code is governed by BSD-style licenses in licenses/quiche.txt and LICENSE.
// Go adaptation of quiche/quic/core/batch_writer/quic_batch_writer_buffer.cc
// for net/quic/quic_chromium_packet_writer.cc in NaiveProxy v154.0.8037.49-5.

package core

import "sync"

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

func (w *chromiumPacketWriter) pushBufferedWrite(packet []byte) bool {
	dst := w.getNextWriteLocation(len(packet))
	if dst == nil {
		return false
	}
	// Usually the creator serialized directly into this slot.
	copy(dst, packet)
	if b := w.batch; b != nil {
		b.sizes[b.count] = len(packet)
		b.count++
	} else {
		w.buffered = len(packet)
	}
	return true
}

func (w *chromiumPacketWriter) releaseBatch() {
	if b := w.batch; b != nil {
		b.next, b.count = 0, 0
		w.batch = nil
		writeBatches.Put(b)
	}
}
