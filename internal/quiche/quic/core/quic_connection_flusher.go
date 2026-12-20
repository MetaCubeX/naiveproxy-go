// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

// The current builder is QuicPacketCreator's pending packet. A change of
// encryption level flushes it before another builder can observe its number.
type scopedPacketFlusher struct {
	conn                *quicConnection
	active              bool
	handshakePacketSent bool
	sendingPing         bool

	now       time.Time
	current   *packetBuilder
	coalesced *coalescedPacket
	err       error
}

func (conn *quicConnection) scopedPacketFlusher(dst []byte, now time.Time) scopedPacketFlusher {
	f := scopedPacketFlusher{conn: conn, now: now, current: &conn.creator.packet, coalesced: &conn.coalescedPacket, handshakePacketSent: conn.handshakePacketSent}
	if !conn.creator.flusherAttached {
		f.active = true
		conn.creator.flusherAttached = true
		conn.coalescedPacket.limit = uint16(conn.maxPacketLength())
		// A concurrent Write owns its buffer until completion. A timeout
		// can still create a probe for buffered_packets_ during that write.
		if conn.writer == nil || !conn.writer.isWriteBlocked() {
			conn.coalescedPacket.buffer = dst
		}
	}
	return f
}

func (conn *quicConnection) startPacket(level encryptionLevel, limit int) (packetBuilder, bool) {
	maxPacketLength := conn.maxPacketLength()
	n := conn.creator.packetNumberLength
	p := conn.creator.startPacket(level, n, maxPacketLength)
	if limit < p.limit && !p.setSoftMaxPacketLength(limit) {
		return packetBuilder{}, false
	}
	return p, p.packetSize()+minPlaintextPacketSize(n) <= p.maxPlaintextSize
}

// SetDefaultEncryptionLevel flushes pending frames. The connected writer
// resumes at the same level after a full datagram or a second packet of
// that level. Only the last CRYPTO packet can share space with later data.
func (f *scopedPacketFlusher) packetAtLevel(level encryptionLevel) *packetBuilder {
	conn := f.conn
	if f.err != nil || f.current.err != nil || conn.err != nil || !encryptionLevelIsValid(level) || conn.framer.encrypter[level] == nil {
		return nil
	}
	if f.current.framer != nil {
		if f.current.encryptionLevel == level {
			return f.current
		}
		if !f.flushCurrentPacket() {
			return nil
		}
	}
	if f.coalesced.direct != nil || (f.coalesced.length == 0 && !conn.bufferedPackets.Empty() && !conn.inProbeTimeOut && !f.sendingPing) {
		return nil
	}
	// QuicCoalescedPacket keeps separate ciphertexts and serializes them
	// by encryption level. An Initial ACK can therefore follow Handshake
	// data here. Only a second packet at the same level needs a new datagram.
	if f.coalesced.containsPacketOfEncryptionLevel(level) {
		return nil
	}
	limit, ok := f.coalesced.packetLengthLimit(&conn.creator, level)
	if !ok {
		return nil
	}
	p, ok := conn.startPacket(level, limit)
	if !ok {
		return nil
	}
	p.delegate, p.now = conn, f.now
	*f.current = p
	return f.current
}

func (f *scopedPacketFlusher) packetForData(level encryptionLevel, typ transmissionType) *packetBuilder {
	p := f.packetAtLevel(level)
	if p != nil {
		p.setTransmissionType(typ)
		p.maybeBundleOpportunistically()
		if p.err != nil || p.framer == nil {
			return nil
		}
	}
	return p
}

func (f *scopedPacketFlusher) applicationPacket(typ transmissionType) *packetBuilder {
	if !f.conn.visitor.cryptoStream.encryptionEstablished {
		return nil
	}
	return f.packetForData(f.conn.framer.getEncryptionLevelToSendApplicationData(), typ)
}

func (f *scopedPacketFlusher) flushCurrentPacket() bool {
	if f.err == nil {
		f.err = f.current.flushCurrentPacket(f.conn, f.now)
	}
	return f.err == nil
}

// Finish the outer ScopedPacketFlusher. A continuation still belongs to the
// same ConsumeData or WritePendingCryptoRetransmission call.
func (f *scopedPacketFlusher) clear() {
	if !f.active {
		return
	}
	f.detach()
	*f.current = packetBuilder{}
}

func (f *scopedPacketFlusher) detach() {
	if !f.active {
		return
	}
	f.conn.creator.flusherAttached = false
	f.conn.pendingRetransmissionAlarm = false
	f.coalesced.clear()
}

// Chromium calls SendConnectionClosePacket inside frame processing. Go
// propagates the failure to the reader first. Keep the partly built packet,
// including a nested bundle delayed by a previous asynchronous socket write.
func (f *scopedPacketFlusher) prepareForConnectionClose() {
	s := f.conn.visitor
	if s.flusher.beforeControl != 0 && !s.creator.hasPendingFrames() {
		if p := f.packetAtLevel(application); p != nil {
			// The final datagram owns separate storage. writeClosingPackets
			// drains a previous submission before handing this one to UDP.
			// The buffered QPACK instructions only populate this datagram.
			if s.writer != nil && s.writer.isWriteBlocked() && !s.writer.retryTimer.IsRunning() {
				p.delegate = nil
			}
			bundled := s.flusher.flushDirectWrites(p)
			p.delegate = f.conn
			if bundled {
				s.controlFrameManager.writeBufferedFrames(p)
			}
		}
	}
	if f.conn.creator.hasPendingFrames() {
		f.detach()
	} else {
		f.clear()
	}
}

// Release the packet scope after a UDP read or a deferred decryption pass.
// The Go socket can still be busy with the previous datagram.
func (f *scopedPacketFlusher) finishReceive(writer *chromiumPacketWriter, err error) error {
	if closeFrame, ok := err.(*ConnectionError); ok && !closeFrame.Remote && !f.conn.silent && f.current.err == nil {
		f.prepareForConnectionClose()
		return err
	}
	if err != nil {
		f.clear()
		return err
	}
	return f.submit(writer)
}

func (f *scopedPacketFlusher) submit(writer *chromiumPacketWriter) error {
	wire, err := f.flush()
	if err != nil {
		return err
	}
	if len(wire) > 0 {
		writer.writePacket(wire)
	}
	return nil
}

func (f *scopedPacketFlusher) flush() ([]byte, error) {
	if !f.active {
		return nil, f.err
	}
	defer f.clear()
	conn := f.conn
	if conn.err != nil {
		return nil, conn.err
	}
	if at := conn.received.getEarliestAckTimeout(); !at.IsZero() {
		if expired(at, f.now) && !conn.canWrite(noRetransmittableData, f.now) {
			conn.ackAlarm = time.Time{}
		} else if conn.ackAlarm.IsZero() || conn.ackAlarm.After(at) {
			updateAlarm(&conn.ackAlarm, at, 0)
		}
	}
	if expired(conn.ackAlarm, f.now) {
		if expired(conn.sendAlarm, f.now) {
			conn.ackAlarm = time.Time{}
		} else {
			conn.sendAllPendingAcks(f)
		}
	}
	if !conn.flusher.continuing && conn.bufferedPackets.Empty() {
		conn.maybeCoalescePacketOfHigherSpace(f.now)
		if conn.err != nil {
			return nil, conn.err
		}
	}
	if !f.flushCurrentPacket() {
		return nil, f.err
	}
	conn.creator.flusherAttached = false
	wire, err := conn.flushCoalescedPacket()
	if err != nil {
		return nil, err
	}
	if len(wire) == 0 && (conn.writer == nil || !conn.writer.isWriteBlocked()) {
		wire = conn.writeQueuedPackets()
	}
	if !f.handshakePacketSent && conn.handshakePacketSent {
		conn.visitor.cryptoStream.onHandshakePacketSent(f.now)
	}
	if !conn.flusher.continuing {
		conn.checkIfApplicationLimited()
	}
	if conn.pendingRetransmissionAlarm {
		conn.setRetransmissionAlarm(f.now)
		conn.pendingRetransmissionAlarm = false
	}
	return wire, nil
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
