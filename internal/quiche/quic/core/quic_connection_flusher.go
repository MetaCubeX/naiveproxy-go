// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"
	"time"
)

// The worker borrows a complete datagram until the write callback.
// An additional buffered packet must retain both ciphertexts in order.
func (conn *quicConnection) bufferPacket(packet []byte) {
	if first := conn.flusher.packet; first != nil {
		conn.bufferedPackets.PushBack(bytes.Clone(first))
		conn.flusher.packet = nil
	}
	conn.bufferedPackets.PushBack(bytes.Clone(packet))
}

func (conn *quicConnection) popBufferedPacket() []byte {
	wire := *conn.bufferedPackets.Front()
	conn.bufferedPackets.PopFront()
	return wire
}

func (st *Stream) ScopedPacketFlusher() func() { return st.session.ScopedPacketFlusher() }

// ScopedPacketFlusher extends the connection's packet scope over several
// application writes. Only the outermost scope owns the writer's buffer.
func (s *Session) ScopedPacketFlusher() func() {
	if s.packetCreator.flusherAttached || s.writer == nil || s.err != nil {
		return func() {}
	}
	f := s.scopedPacketFlusher(nil, time.Now())
	return f.close
}

// Only the outer scope flushes the connection's packet creator and
// commits the resulting datagrams to the writer.
type scopedPacketFlusher struct {
	conn                *quicConnection
	active              bool
	handshakePacketSent bool

	now time.Time
}

func (conn *quicConnection) scopedPacketFlusher(dst []byte, now time.Time) scopedPacketFlusher {
	f := scopedPacketFlusher{
		conn: conn, now: now,
		handshakePacketSent: conn.handshakePacketSent,
	}
	if !conn.packetCreator.flusherAttached {
		f.active = true
		if now.IsZero() {
			f.now = time.Now()
		}
		conn.flusher.now = f.now

		conn.packetCreator.flusherAttached = true
		conn.alarms.deferUnderlyingAlarmScheduling()
		// A concurrent Write owns its buffer until completion. A timeout
		// can still create a probe for buffered_packets_ during that write.
		if conn.writer == nil || !conn.writer.isWriteBlocked() {
			if dst == nil && conn.writer != nil {
				dst = conn.writer.buffer[:]
			}
			conn.flusher.buffer = dst
			if !conn.sendingConnectionClose {
				conn.flusher.batchWriter = conn.writer
			}
		}
	} else {
		f.now = conn.flusher.now
	}
	return f
}

// Finish the outer scope after its last packet has been serialized.
func (f *scopedPacketFlusher) clear() {
	if !f.active {
		return
	}
	f.detach()
	f.conn.packetCreator.clearPacket()
	f.conn.packetCreator.removeSoftMaxPacketLength()
}

func (f *scopedPacketFlusher) detach() {
	if !f.active {
		return
	}
	f.conn.packetCreator.flusherAttached = false
	f.conn.flusher = packetFlusher{}
	f.conn.pendingRetransmissionAlarm = false
	f.conn.coalescedPacket.clear()
	f.conn.alarms.resumeUnderlyingAlarmScheduling()
}

// Keep a partly built packet for SendConnectionClosePacket if a
// local protocol error interrupted a receive callback.
func (f *scopedPacketFlusher) finishReceive() {
	if frame, ok := f.conn.err.(*ConnectionError); ok && !frame.Remote && !f.conn.silent && f.conn.packetCreator.hasPendingFrames() {
		f.detach()
		return
	}
	f.close()
}

func (f *scopedPacketFlusher) close() {
	if !f.active {
		return
	}
	// A nested OnCanWrite may already have filled the batch even when
	// pacing prevents a final packet. Flush detaches the scope.
	writer := f.conn.flusher.batchWriter
	wire := f.flush()
	if f.conn.err == nil && writer != nil {
		writer.submitPacket(wire)
	}
}

func (f *scopedPacketFlusher) flush() []byte {
	if !f.active {
		return nil
	}
	defer f.clear()
	conn := f.conn
	if conn.err != nil {
		return nil
	}
	if at := conn.uberReceivedPacketManager.getEarliestAckTimeout(); !at.IsZero() {
		if expired(at, f.now) && !conn.canWrite(noRetransmittableData, f.now) {
			conn.ackAlarm().cancel()
		} else if !conn.ackAlarm().isSet() || conn.ackAlarm().deadline().After(at) {
			conn.ackAlarm().update(at, 0)
		}
	}
	if expired(conn.ackAlarm().deadline(), f.now) {
		if expired(conn.sendAlarm().deadline(), f.now) {
			conn.ackAlarm().cancel()
		} else {
			conn.sendAllPendingAcks()
		}
	}
	if conn.bufferedPackets.Empty() {
		conn.maybeCoalescePacketOfHigherSpace(f.now)
		if conn.err != nil {
			return nil
		}
	}
	conn.packetCreator.flush()
	if !conn.flushCoalescedPacket() {
		return nil
	}
	wire := conn.flusher.packet
	if len(wire) == 0 && !conn.bufferedPackets.Empty() && (conn.writer == nil || !conn.writer.isWriteBlocked()) {
		wire = conn.popBufferedPacket()
	}
	if !f.handshakePacketSent && conn.handshakePacketSent {
		conn.visitor.cryptoStream.onHandshakePacketSent(f.now)
	}
	conn.packetCreator.setTransmissionType(notRetransmission)
	conn.checkIfApplicationLimited()
	if conn.pendingRetransmissionAlarm {
		conn.setRetransmissionAlarm(f.now)
		conn.pendingRetransmissionAlarm = false
	}
	return wire
}

// Changing levels flushes pending frames on entry and again on return.
// A nested ScopedPacketFlusher stays attached to its caller's datagram.
type scopedEncryptionLevelContext struct {
	connection             *quicConnection
	latchedEncryptionLevel encryptionLevel
}

func (conn *quicConnection) scopedEncryptionLevelContext(level encryptionLevel) scopedEncryptionLevelContext {
	scope := scopedEncryptionLevelContext{connection: conn, latchedEncryptionLevel: conn.encryptionLevel}
	conn.setDefaultEncryptionLevel(level)
	return scope
}

func (scope scopedEncryptionLevelContext) restore() {
	if scope.connection.err != nil && !scope.connection.sendingConnectionClose {
		return
	}
	scope.connection.setDefaultEncryptionLevel(scope.latchedEncryptionLevel)
}
