// Copyright 2013 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go I/O for net/quic/quic_chromium_packet_writer.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"io"
	"net"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
)

type datagramWrite struct {
	n    int
	err  error
	sent int // Successful datagrams preceding this result.
}

// The connection owns its writer before session initialization. Start the
// blocking worker only once the session takes responsibility for the socket.
func newChromiumPacketWriter(runner *chromium.SingleThreadTaskRunner) *chromiumPacketWriter {
	return &chromiumPacketWriter{runner: runner, pending: make(chan []byte, 1), completed: make(chan datagramWrite, 1)}
}

func writeDatagram(udp net.Conn, packet []byte) datagramWrite {
	n, err := udp.Write(packet)
	if err == nil && n != len(packet) {
		err = io.ErrShortWrite
	}
	return datagramWrite{n: n, err: err}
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

// The pending channel hands the worker an immutable sequence. Stop at
// the first failed write. The network sequence owns retries and timers.
func (w *chromiumPacketWriter) writePackets(udp net.Conn, wake func()) {
	defer close(w.completed)
	for packet := range w.pending {
		result := writeDatagram(udp, packet)
		if b := w.batch; b != nil {
			for i := b.next + 1; result.err == nil && i < b.count; i++ {
				result = writeDatagram(udp, b.packet(i))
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
