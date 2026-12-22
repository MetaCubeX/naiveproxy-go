// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_packet_writer.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

const maxWriteRetries = 12

// The active session and a path under validation have different delegates.
// The host writer always completes on the network sequence.
type packetWriterDelegate interface {
	onWriteError(error)
	onWriteUnblocked()
}

// The protocol loop owns the writer and its reusable serialization buffer.
// While blocked, packet holds the ciphertext awaiting completion. Retrying
// a socket write must not allocate another packet number, advance a key
// phase, count the packet in flight again, or change the ciphertext.
type chromiumPacketWriter struct {
	delegate          packetWriterDelegate
	packet            []byte
	forceWriteBlocked bool
	retryCount        int32
	retryTimer        chromium.OneShotTimer

	// Storage and completion channels for the blocking socket worker.
	buffer     [maxOutgoingPacketSize]byte
	buffered   int
	runner     *chromium.SingleThreadTaskRunner
	pending    chan []byte
	completed  chan datagramWrite
	batch      *writeBatch
	finalWrite bool
}

func (w *chromiumPacketWriter) setForceWriteBlocked(blocked bool) {
	w.forceWriteBlocked = blocked
	if !w.isWriteBlocked() && w.delegate != nil {
		w.delegate.onWriteUnblocked()
	}
}

// WritePacket accepts a datagram into the current batch. As with
// QuicBatchWriterBase, WRITE_STATUS_OK here need not mean a socket write.
// Only Flush hands a batch to the worker, so an ACK or path response
// generated in the same scope can still reach the connection's queue.
func (w *chromiumPacketWriter) writePacket(packet []byte) writeStatus {
	dst := w.getNextWriteLocation(len(packet))
	if dst == nil {
		return writeStatusBlocked
	}
	// Usually the creator serialized directly into this slot.
	copy(dst, packet)
	if b := w.batch; b != nil {
		b.sizes[b.count] = len(packet)
		b.count++
	} else {
		w.buffered = len(packet)
	}
	return writeStatusOK
}

func (w *chromiumPacketWriter) retryPacketAfterNoBuffers() {
	w.pending <- w.packet
}

func (w *chromiumPacketWriter) isWriteBlocked() bool { return w.forceWriteBlocked || w.packet != nil }

func (*chromiumPacketWriter) messageTooBigErrorCode() base.NetError {
	return base.ERR_MSG_TOO_BIG
}

func (w *chromiumPacketWriter) onWriteComplete(result datagramWrite) {
	packet := w.takeCompletedPacket(result)
	if w.delegate == nil {
		w.releaseBatch()
		return
	}
	if result.err != nil {
		// A partial net.Conn.Write cannot safely be retried. The proxy
		// does not migrate to another network on socket write errors.
		if result.n == 0 && w.maybeRetryAfterWriteError(result.err, packet) {
			return
		}
	}
	w.releaseBatch()
	w.retryCount = 0
	if result.err != nil {
		w.delegate.onWriteError(result.err)
	} else if !w.forceWriteBlocked {
		w.delegate.onWriteUnblocked()
	}
}

func (w *chromiumPacketWriter) maybeRetryAfterWriteError(err error, packet []byte) bool {
	if base.MapSystemError(err) != base.ERR_NO_BUFFER_SPACE {
		return false
	}
	if w.retryCount >= maxWriteRetries {
		return false
	}
	if w.runner != nil {
		w.retryTimer.Start(w.runner, time.Millisecond<<w.retryCount, w.retryPacketAfterNoBuffers)
	}
	w.retryCount++
	w.packet = packet
	return true
}

func (*chromiumPacketWriter) getMaxPacketSize() uint64 {
	return maxOutgoingPacketSize
}
