// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_packet_writer.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"net"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

const maxWriteRetries = 12

// The active session and a path under validation have different delegates.
// The host writer always completes on the network sequence.
type packetWriterDelegate interface {
	onWriteError(error)
	onWriteUnblocked(time.Time)
}

// The protocol loop owns the writer and its reusable serialization buffer.
// While blocked, packet holds the ciphertext awaiting completion. Retrying
// a socket write must not allocate another packet number, advance a key
// phase, count the packet in flight again, or change the ciphertext.
type chromiumPacketWriter struct {
	buffer     [maxOutgoingPacketSize]byte
	packet     []byte
	retryCount int32
	retryTimer chromium.OneShotTimer
	runner     *chromium.SingleThreadTaskRunner
	pending    chan []byte
	completed  chan datagramWrite
	batch      *writeBatch

	delegate          packetWriterDelegate
	forceWriteBlocked bool
}

type datagramWrite struct {
	n    int
	err  error
	sent int // Successful datagrams preceding this result.
}

func (w *chromiumPacketWriter) setForceWriteBlocked(blocked bool, now time.Time) {
	w.forceWriteBlocked = blocked
	if !w.isWriteBlocked() && w.delegate != nil {
		w.delegate.onWriteUnblocked(now)
	}
}

func (w *chromiumPacketWriter) writePacket(packet []byte) {
	w.packet = packet
	w.pending <- packet
}

func (w *chromiumPacketWriter) retryPacketAfterNoBuffers() {
	w.pending <- w.packet
}

func (w *chromiumPacketWriter) isWriteBlocked() bool { return w.forceWriteBlocked || w.packet != nil }

func (*chromiumPacketWriter) messageTooBigErrorCode() base.NetError {
	return base.ERR_MSG_TOO_BIG
}

func (*chromiumPacketWriter) getMaxPacketSize() uint64 {
	return maxOutgoingPacketSize
}

func (w *chromiumPacketWriter) maybeRetryAfterWriteError(err error, packet []byte) bool {
	if base.MapSystemError(err) != base.ERR_NO_BUFFER_SPACE {
		return false
	}
	if w.retryCount >= maxWriteRetries {
		return false
	}
	w.packet = packet
	// The final CONNECTION_CLOSE is written after the runner detaches.
	// A failed close datagram cannot be resubmitted on a later turn.
	if w.runner != nil {
		w.retryTimer.Start(w.runner, time.Millisecond<<w.retryCount, w.retryPacketAfterNoBuffers)
	}
	w.retryCount++
	return true
}

// A final CONNECTION_CLOSE has no future event loop to receive callbacks.
// Complete its bounded write synchronously before closing the socket.
func (w *chromiumPacketWriter) writePacketToSocket(udp net.Conn, packet []byte) error {
	w.packet = packet
	w.retryTimer.Stop()
	return w.onWriteComplete(writePacketToSocketImpl(udp, packet))
}

func (w *chromiumPacketWriter) onWriteComplete(result datagramWrite) error {
	packet := w.packet
	w.packet = nil
	if result.err != nil && result.sent != 0 {
		packet = w.advanceBatch(result.sent)
	}
	if result.err != nil && result.n == 0 && w.maybeRetryAfterWriteError(result.err, packet) {
		return nil
	}
	w.releaseBatch()
	w.retryCount = 0
	if w.delegate != nil {
		if result.err != nil {
			w.delegate.onWriteError(result.err)
		} else if !w.forceWriteBlocked {
			w.delegate.onWriteUnblocked(time.Now())
		}
	}
	return result.err
}
