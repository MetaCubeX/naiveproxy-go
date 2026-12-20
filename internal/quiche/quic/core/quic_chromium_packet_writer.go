// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_packet_writer.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"io"
	"net"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

const maxWriteRetries = 12

// The protocol loop owns both the writer and its reusable serialization
// buffer. While blocked, packet borrows that buffer exclusively. Retrying
// a socket write must not allocate another packet number, advance a key
// phase, count the packet in flight again, or change the ciphertext.
type chromiumPacketWriter struct {
	buffer     [maxOutgoingPacketSize]byte
	packet     []byte
	retryCount int32
	retryAt    time.Time
	pending    chan []byte
	completed  chan datagramWrite

	forceWriteBlocked bool
}

type datagramWrite struct {
	n   int
	err error
}

// net.Conn.Write can block. Its single worker models Chromium's
// ERR_IO_PENDING completion without a goroutine per datagram.
func newChromiumPacketWriter(udp net.Conn) *chromiumPacketWriter {
	w := &chromiumPacketWriter{pending: make(chan []byte, 1), completed: make(chan datagramWrite, 1)}
	go w.writePackets(udp)
	return w
}

func (w *chromiumPacketWriter) writePackets(udp net.Conn) {
	defer close(w.completed)
	for packet := range w.pending {
		w.completed <- writePacketToSocketImpl(udp, packet)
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
}

func (w *chromiumPacketWriter) writePacket(packet []byte) {
	w.packet = packet
	w.pending <- packet
}

func (w *chromiumPacketWriter) retryPacketAfterNoBuffers() {
	w.retryAt = time.Time{}
	w.pending <- w.packet
}

func (w *chromiumPacketWriter) isWriteBlocked() bool { return w.forceWriteBlocked || w.packet != nil }

func (w *chromiumPacketWriter) maybeRetryAfterWriteError(err error, packet []byte, now time.Time) bool {
	if base.MapSystemError(err) != base.ERR_NO_BUFFER_SPACE {
		return false
	}
	if w.retryCount >= maxWriteRetries {
		return false
	}
	w.packet = packet
	w.retryAt = now.Add(time.Millisecond << w.retryCount)
	w.retryCount++
	return true
}

func writePacketToSocketImpl(udp net.Conn, packet []byte) datagramWrite {
	n, err := udp.Write(packet)
	if err == nil && n != len(packet) {
		err = io.ErrShortWrite
	}
	return datagramWrite{n, err}
}

// A final CONNECTION_CLOSE has no future event loop to receive callbacks.
// Complete its bounded write synchronously before closing the socket.
func (w *chromiumPacketWriter) writePacketToSocket(udp net.Conn, packet []byte) error {
	w.packet = packet
	w.retryAt = time.Time{}
	return w.onWriteComplete(writePacketToSocketImpl(udp, packet))
}

func (w *chromiumPacketWriter) onWriteComplete(result datagramWrite) error {
	packet := w.packet
	w.packet = nil
	if result.err != nil && result.n == 0 && w.maybeRetryAfterWriteError(result.err, packet, time.Now()) {
		return nil
	}
	w.retryCount = 0
	w.retryAt = time.Time{}
	return result.err
}

// An asynchronous Go write can finish during a packet callback. Make the
// socket buffer available before attempting a nested response without
// blocking the protocol loop on an outstanding send or ENOBUFS backoff.
func (conn *quicConnection) takeWriteCompletion() {
	writer := conn.writer
	if writer == nil || writer.forceWriteBlocked || writer.packet == nil || !writer.retryAt.IsZero() {
		return
	}
	// A newly promoted writer must run its first OnWriteUnblocked on
	// the event loop, outside the current packet's nested callbacks.
	if m := conn.visitor.migration; m != nil && m.sendPacketAfterMigration {
		return
	}
	select {
	case result := <-writer.completed:
		if err := writer.onWriteComplete(result); err != nil {
			conn.onWriteError(err)
		}
	default:
	}
}

// OnWriteComplete calls the active session's delegate synchronously.
// Probing and closing sockets have separate completion paths.
func (w *chromiumPacketWriter) dispatchWriteComplete(s *Session, result datagramWrite) {
	if err := w.onWriteComplete(result); err != nil {
		s.onWriteError(err)
	} else if s.err == nil && !w.isWriteBlocked() {
		s.onWriteUnblocked(time.Now())
	}
}
