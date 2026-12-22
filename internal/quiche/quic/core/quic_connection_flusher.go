// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection.cc in NaiveProxy v154.0.8037.49-5.

package core

import "bytes"

func (conn *quicConnection) bufferPacket(packet []byte) {
	conn.bufferedPackets.PushBack(bytes.Clone(packet))
}

func (st *Stream) ScopedPacketFlusher() func() { return st.session.ScopedPacketFlusher() }

// ScopedPacketFlusher extends the connection's packet scope over several
// application writes. Only the outermost scope owns the writer's buffer.
func (s *Session) ScopedPacketFlusher() func() {
	if s.packetCreator.flusherAttached || !s.connected() {
		return func() {}
	}
	f := s.scopedPacketFlusher()
	return f.flush
}

// Only the outer scope flushes the connection's packet creator.
type scopedPacketFlusher struct {
	conn                *quicConnection
	active              bool
	handshakePacketSent bool
}

func (conn *quicConnection) scopedPacketFlusher() scopedPacketFlusher {
	f := scopedPacketFlusher{conn: conn, handshakePacketSent: conn.handshakePacketSent}
	if !conn.packetCreator.flusherAttached {
		f.active = true
		conn.packetCreator.flusherAttached = true
		conn.alarms.deferUnderlyingAlarmScheduling()
	}
	return f
}

func (f *scopedPacketFlusher) flush() {
	conn := f.conn
	if !conn.connected() || !f.active {
		return
	}
	if at := conn.uberReceivedPacketManager.getEarliestAckTimeout(); !at.IsZero() {
		if !at.After(conn.clock.approximateNow()) && !conn.canWrite(noRetransmittableData) {
			conn.ackAlarm().cancel()
		} else if !conn.ackAlarm().isSet() || conn.ackAlarm().deadline().After(at) {
			conn.ackAlarm().update(at, 0)
		}
	}
	if conn.ackAlarm().isSet() && !conn.ackAlarm().deadline().After(conn.clock.approximateNow()) {
		if conn.sendAlarm().isSet() && !conn.sendAlarm().deadline().After(conn.clock.approximateNow()) {
			conn.ackAlarm().cancel()
		} else {
			conn.sendAllPendingAcks()
		}
	}
	conn.maybeCoalescePacketOfHigherSpace()
	conn.packetCreator.flush()
	conn.flushCoalescedPacket()
	conn.flushPackets(conn.inCloseConnection)
	if !conn.connected() {
		return
	}
	if !f.handshakePacketSent && conn.handshakePacketSent {
		conn.visitor.onHandshakePacketSent()
	}
	conn.packetCreator.setTransmissionType(notRetransmission)
	conn.checkIfApplicationLimited()
	if conn.pendingRetransmissionAlarm {
		conn.setRetransmissionAlarm()
		conn.pendingRetransmissionAlarm = false
	}
	conn.alarms.resumeUnderlyingAlarmScheduling()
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
	if !scope.connection.connected() {
		return
	}
	scope.connection.setDefaultEncryptionLevel(scope.latchedEncryptionLevel)
}
