// Copyright 2013 The Chromium Authors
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

// QuicBatchWriterBase::InternalWritePacket permits a buffered success.
// Leave the last datagram in the outer packet scope until Flush. A second
// ACK or PATH_RESPONSE can then be queued behind it before the worker starts.
func (w *chromiumPacketWriter) writePacket(packet []byte) writeStatus {
	if !w.pushBufferedWrite(packet) {
		return writeStatusBlocked
	}
	return writeStatusOK
}

// The host socket always completes asynchronously. As in the ERR_IO_PENDING
// branch, keep the submitted ciphertext until OnWriteComplete or teardown.
func (w *chromiumPacketWriter) writePacketToSocketImpl(packet []byte) writeStatus {
	w.packet = packet
	w.pending <- packet
	return writeStatusBlockedDataBuffered
}

func (w *chromiumPacketWriter) retryPacketAfterNoBuffers() {
	w.writePacketToSocketImpl(w.packet)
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

// Flush submits all accepted datagrams. The worker borrows their storage
// until OnWriteComplete, including when the socket blocks or needs a retry.
func (w *chromiumPacketWriter) flush() writeStatus {
	if w.isWriteBlocked() {
		return writeStatusBlocked
	}
	if w.batch != nil {
		return w.writePacketToSocketImpl(w.batch.packet(0))
	}
	if w.buffered == 0 {
		return writeStatusOK
	}
	packet := w.buffer[:w.buffered]
	w.buffered = 0
	return w.writePacketToSocketImpl(packet)
}
