// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"
	"time"
)

func (conn *quicConnection) onStreamReset(id uint32, code resetErrorCode) {
	if code == rStreamNoError {
		return
	}
	if conn.creator.hasPendingStreamFramesOfStream(id) {
		// An active packet always belongs to an outer flusher. Serialize it
		// before the stream releases the ranges referenced by the packet.
		flusher := conn.scopedPacketFlusher(nil, time.Now())
		if !flusher.flushCurrentPacket() {
			conn.visitor.fail(flusher.err, false)
		}
	}
}

func (conn *quicConnection) sendCryptoData(flusher *scopedPacketFlusher, level encryptionLevel, writeLength, offset uint64) (bytesConsumed, tailLength uint64) {
	if writeLength == 0 {
		return 0, 0
	}
	substream := &conn.visitor.cryptoStream.substreams[getPacketNumberSpace(level)]
	return flusher.current.consumeCryptoData(flusher, substream, writeLength, offset)
}

func (conn *quicConnection) sendStreamData(p *packetBuilder, id uint32, writeLength, offset uint64, fin bool, fast *bool) (uint64, bool) {
	if !fin && writeLength == 0 {
		return 0, false
	}
	return p.consumeData(id, writeLength, offset, fin, fast)
}

func (conn *quicConnection) sendControlFrame(p *packetBuilder, frame quicFrame) bool {
	level := p.encryptionLevel
	if (level == initial || level == handshake) && frame.typ != fPing {
		return false
	}
	if !p.consumeRetransmittableControlFrame(frame) {
		return false
	}
	if frame.typ == fPing {
		if err := p.flushCurrentPacket(conn, p.now); err != nil {
			p.err = err
		}
		conn.sent.stats.pingFramesSent++
	}
	if frame.typ == fDataBlocked || frame.typ == fStreamDataBlocked {
		conn.sent.stats.blockedFramesSent++
	}
	return true
}

func (conn *quicConnection) sendPathResponse(dataBuffer []byte) bool {
	if conn.framer.encrypter[application] == nil {
		return false
	}
	if m := conn.visitor.migration; m != nil && m.receiving != nil && m.receiving != conn.visitor.reader {
		path := m.validator.path
		if path != nil && m.receiving != path.reader {
			path = nil
		}
		return conn.writePathProbe(path, fPathResponse, dataBuffer, conn.lastReceivedPacketInfo.now)
	}
	if !conn.creator.flusherAttached {
		return false
	}
	// On the default path, queue the response in the packet being
	// processed, before OnCanWrite adds any ACKs.
	f := conn.scopedPacketFlusher(nil, conn.lastReceivedPacketInfo.now)
	p := f.packetAtLevel(application)
	return p != nil && p.addPathResponseFrame(dataBuffer)
}

// The connected socket is the sole probing writer.
func (conn *quicConnection) sendConnectivityProbingPacket(dst []byte, now time.Time) ([]byte, error) {
	conn.probePending = false
	var challenge [8]byte
	if err := conn.creator.random.randBytes(challenge[:]); err != nil {
		return nil, err
	}

	if len(dst) < conn.maxPacketLength() {
		return nil, newConnectionCloseFrame(qFailedToSerializePacket, 0, "Insufficient datagram capacity", 0)
	}
	packet, ok := conn.creator.serializePathChallengeConnectivityProbingPacket(dst[:conn.maxPacketLength()], challenge[:])
	if !ok {
		return nil, newConnectionCloseFrame(qFailedToSerializePacket, 0, "Failed to encrypt connectivity probe", 0)
	}
	conn.sent.onPacketSent(&packet, now, false, true)
	return packet.encryptedBuffer, nil
}

// The protocol loop calls OnCanWrite only when the UDP writer is writable.
func (conn *quicConnection) onCanWrite(dst []byte, now time.Time) ([]byte, error) {
	if conn.err != nil {
		return nil, conn.err
	}
	if conn.writer != nil && conn.writer.isWriteBlocked() {
		return nil, newConnectionCloseFrame(qInternalError, 0, "Writer is blocked while calling OnCanWrite.", 0)
	}
	flusher := conn.scopedPacketFlusher(dst, now)
	if wire := conn.writeQueuedPackets(); len(wire) > 0 {
		// One submission blocks the writer. Its completion resumes the
		// pending ACK and session callbacks with a fresh datagram.
		flusher.clear()
		return wire, nil
	}
	conn.flusher.continuing = false
	if conn.probePending {
		flusher.clear()
		return conn.sendConnectivityProbingPacket(dst, now)
	}
	ackTimeout := conn.received.getEarliestAckTimeout()
	if expired(ackTimeout, now) {
		conn.sendAllPendingAcks(&flusher)
	}
	if !conn.canWrite(hasRetransmittableData, now) {
		conn.visitor.pauseStreamWrites()
		return flusher.flush()
	}
	conn.visitor.onCanWrite(&flusher)
	// Resume the remainder of synchronous stream writes on the socket
	// completion. They have not re-entered QUICHE's blocked stream list.
	if !conn.flusher.continuing && len(conn.flusher.direct) == 0 &&
		conn.visitor.willingAndAbleToWrite() && conn.sendAlarm.IsZero() && conn.canWrite(hasRetransmittableData, now) {
		conn.sendAlarm = now
	}
	return flusher.flush()
}

func (conn *quicConnection) hasQueuedData() bool {
	return conn.creator.hasPendingFrames() || !conn.bufferedPackets.Empty()
}

// The asynchronous socket becomes blocked after accepting one datagram.
// The next write completion resumes at the new front of buffered_packets_.
func (conn *quicConnection) writeQueuedPackets() []byte {
	if conn.bufferedPackets.Empty() {
		return nil
	}
	wire := *conn.bufferedPackets.Front()
	conn.bufferedPackets.PopFront()
	return wire
}

// QuicConnection::OnSendAlarm and WriteIfNotBlocked. The Go session
// lends the connection its UDP writer and reusable datagram buffer.
func (conn *quicConnection) writeIfNotBlocked(writer *chromiumPacketWriter, dst []byte, now time.Time) error {
	if conn.framer.isProcessingPacket {
		return nil
	}
	if conn.isMissingDestinationConnectionID() {
		return nil
	}
	if writer != nil && !writer.isWriteBlocked() {
		wire, err := conn.onCanWrite(dst, now)
		if err != nil {
			return err
		}
		if len(wire) != 0 {
			writer.writePacket(wire)
		}
	}
	return nil
}

func (conn *quicConnection) isMissingDestinationConnectionID() bool {
	return conn.peerIssuedCIDManager.limit != 0 && conn.creator.serverID.isEmpty()
}

func (conn *quicConnection) shouldGeneratePacket(retransmittable bool, now time.Time) bool {
	if conn.isMissingDestinationConnectionID() {
		return false
	}
	// QUICHE still considers the connection live during SendConnectionClosePacket.
	// The Go event loop has already stored its terminal error at this point.
	if conn.sendingConnectionClose {
		return conn.writer == nil || !conn.writer.isWriteBlocked()
	}
	return conn.canWrite(retransmittable, now)
}

func (conn *quicConnection) canWrite(retransmittable bool, now time.Time) bool {
	if conn.err != nil {
		return false
	}
	if conn.isMissingDestinationConnectionID() {
		return false
	}
	if conn.framer.encrypter[initial] != nil && conn.framer.isProcessingPacket {
		return false
	}
	if conn.fillCoalescedPacket {
		return conn.coalescedPacket.hasSoftMaxPacketLength()
	}
	if conn.sent.pendingTimerTransmissionCount > 0 {
		return true
	}
	// Flushing a previous datagram does not block filling the current one.
	if (conn.coalescedPacket.length == 0 && !conn.bufferedPackets.Empty()) || (conn.writer != nil && conn.writer.isWriteBlocked()) {
		return false
	}
	if !retransmittable {
		return true
	}
	if !conn.sendAlarm.IsZero() {
		return false
	}
	delay := conn.sent.timeUntilSend(now)
	if delay == infiniteDuration {
		conn.sendAlarm = time.Time{}
		return false
	}
	if delay != 0 {
		updateAlarm(&conn.sendAlarm, now.Add(delay), alarmGranularity)
		return false
	}
	return true
}

func (conn *quicConnection) maybeBundleCryptoDataWithAcks(flusher *scopedPacketFlusher) {
	if conn.isHandshakeConfirmed() {
		return
	}
	space := handshakeData
	ackTimeout := conn.received.getAckTimeout(space)
	if ackTimeout.IsZero() || (ackTimeout.After(flusher.now) && ackTimeout.After(conn.received.getEarliestAckTimeout())) {
		return
	}
	if flusher.coalesced.length > 0 {
		return
	}
	if !conn.framer.hasAnEncrypterForSpace(space) {
		return
	}
	conn.sent.retransmitDataOfSpaceIfAny(space, flusher.now)
}

func (conn *quicConnection) onAckAlarm(writer *chromiumPacketWriter, dst []byte, now time.Time) error {
	flusher := conn.scopedPacketFlusher(dst, now)
	conn.sendAllPendingAcks(&flusher)
	return flusher.submit(writer)
}

func (conn *quicConnection) sendAllPendingAcks(flusher *scopedPacketFlusher) {
	conn.ackAlarm = time.Time{}
	conn.maybeBundleCryptoDataWithAcks(flusher)
	conn.visitor.maybeBundleOpportunistically()
	earliestAckTimeout := conn.received.getEarliestAckTimeout()
	if earliestAckTimeout.IsZero() {
		return
	}
	for space := initialData; space <= applicationData; space++ {
		ackTimeout := conn.received.getAckTimeout(space)
		if ackTimeout.IsZero() {
			continue
		}
		if !conn.framer.hasAnEncrypterForSpace(space) {
			continue
		}
		if ackTimeout.After(flusher.now) && ackTimeout.After(earliestAckTimeout) {
			continue
		}
		level := getEncryptionLevelToSendAckOfSpace(space)
		scope := conn.scopedEncryptionLevelContext(level)
		p := flusher.packetAtLevel(level)
		if p == nil || !p.flushAckFrame(conn.received.getUpdatedAckFrame(space, flusher.now)) {
			scope.restore()
			break
		}
		conn.resetAckStates()
		scope.restore()
	}
	if conn.err != nil {
		return
	}
	if timeout := conn.received.getEarliestAckTimeout(); !timeout.IsZero() {
		updateAlarm(&conn.ackAlarm, timeout, alarmGranularity)
	}
	if conn.encryptionLevel != application || !conn.shouldBundleRetransmittableFrameWithAck() {
		return
	}
	conn.consecutiveNonRetransmittable = 0
	if flusher.current.hasPendingRetransmittableFrames() || conn.visitor.willingAndAbleToWrite() {
		return
	}
	// A temporary ACK may already have been flushed. Prepare the
	// application packet for the visitor's synchronous control write.
	flusher.packetAtLevel(application)
	conn.visitor.onAckNeedsRetransmittableFrame()
}

func (conn *quicConnection) shouldBundleRetransmittableFrameWithAck() bool {
	// Naive's client does not enable kEACK for PTO ACKs.
	return conn.consecutiveNonRetransmittable >= maxConsecutiveNonRetransmittablePackets
}

func (conn *quicConnection) maybeBundleOpportunistically(p *packetBuilder, typ transmissionType, now time.Time) {
	if typ == notRetransmission {
		conn.visitor.maybeBundleOpportunistically()
	}
	conn.maybeBundleAck(p, now)
}

func (conn *quicConnection) getUpdatedAckFrame(now time.Time) quicFrame {
	return conn.received.getUpdatedAckFrame(getPacketNumberSpace(conn.encryptionLevel), now)
}

func (conn *quicConnection) resetAckStates() {
	conn.ackAlarm = time.Time{}
	conn.received.resetAckStates(conn.encryptionLevel)
}

func (conn *quicConnection) maybeBundleAck(p *packetBuilder, now time.Time) {
	if p.framer == nil || conn.encryptionLevel == earlyData || p.hasAck || !conn.canWrite(noRetransmittableData, now) {
		return
	}
	space := getPacketNumberSpace(conn.encryptionLevel)
	if conn.received.getAckTimeout(space).IsZero() {
		return
	}
	m := &conn.received.receivedPacketManagers[space]
	saved, alarm := *m, conn.ackAlarm
	conn.resetAckStates()
	if !p.flushAckFrame(conn.getUpdatedAckFrame(now)) {
		// A full packet can consume the last write opportunity while the
		// previous datagram is still in flight. Leave this ACK pending.
		*m, conn.ackAlarm = saved, alarm
	}
}

func (conn *quicConnection) checkIfApplicationLimited() {
	if conn.err != nil {
		return
	}
	applicationLimited := conn.bufferedPackets.Empty() && !conn.visitor.willingAndAbleToWrite()
	if !applicationLimited {
		return
	}
	conn.sent.onApplicationLimited()
}

func (conn *quicConnection) shouldDiscardPacket(level encryptionLevel) bool {
	// The Go session publishes the error before serializing its close frames.
	if conn.err != nil && !conn.sendingConnectionClose {
		return true
	}
	if conn.encryptionLevel == application && level == initial {
		return true
	}
	return false
}

func (conn *quicConnection) getSerializedPacketFate(level encryptionLevel) serializedPacketFate {
	if conn.shouldDiscardPacket(level) {
		return discardPacket
	}
	// The client never sends MTU discovery packets.
	c := &conn.coalescedPacket
	if !conn.coalescingDone {
		if !conn.isHandshakeConfirmed() {
			return coalescePacket
		}
		if c.length > 0 {
			return coalescePacket
		}
	}
	if !conn.bufferedPackets.Empty() || c.direct != nil || conn.writer != nil && conn.writer.isWriteBlocked() {
		return bufferPacket
	}
	return sendToWriter
}

func (conn *quicConnection) serializePacket(p packetBuilder, now time.Time) error {
	p.header.destinationConnectionID = conn.creator.serverID
	p.packetNumber = conn.creator.assignPacketNumber(&p.header)
	p.fate = conn.getSerializedPacketFate(p.encryptionLevel)
	if !p.serializePacket(conn.coalescedPacket.getPacketBuffer(p.limit), true) {
		if p.err != nil {
			return p.err
		}
		return newConnectionCloseFrame(qFailedToSerializePacket, 0, "Failed to serialize packet", 0)
	}
	return conn.creator.onSerializedPacket(conn, &p, now)
}

func (conn *quicConnection) onSerializedPacket(p *packetBuilder, now time.Time) error {
	packet := &p.serializedPacket
	if packet.encryptedBuffer == nil {
		conn.silent = true
		return newConnectionCloseFrame(qEncryptionFailure, 0, "Serialized packet does not have an encrypted buffer.", 0)
	}
	if len(packet.retransmittableFrames) == 0 {
		conn.consecutiveNonRetransmittable++
	} else {
		conn.consecutiveNonRetransmittable = 0
	}
	return conn.writePacket(p, now)
}

func (conn *quicConnection) writePacket(p *packetBuilder, now time.Time) error {
	c := &conn.coalescedPacket
	packet := &p.serializedPacket
	if largest := conn.sent.unacked.largestSent; largest != noPacketNumber && packet.packetNumber < largest {
		return newConnectionCloseFrame(qInternalError, 0, "Packet written out of order.", 0)
	}
	fate := packet.fate
	termination := isTerminationPacket(packet)
	packetNumber := packet.packetNumber
	encryptedLength := uint64(len(packet.encryptedBuffer))
	switch fate {
	case discardPacket:
		conn.sent.stats.packetsDiscarded++
		return nil
	case coalescePacket:
		if err := conn.coalesceSerializedPacket(p); err != nil {
			return err
		}
	case bufferPacket:
		conn.bufferSerializedPacket(packet)
	case sendToWriter:
		conn.coalescingDone = true
		c.direct = packet.encryptedBuffer
		c.length = uint16(len(c.direct))
	}
	if isRetransmittable(packet) && !termination {
		if !conn.blackholeDetector.isDetectionInProgress() {
			conn.blackholeDetector.restartDetection(conn.getPathDegradingDeadline(now), conn.getNetworkBlackholeDeadline(now), conn.getPathMTUReductionDeadline(now))
		}
		conn.idleNetworkDetector.onPacketSent(now)
	}
	// OnPacketSent sees the actual protected length before padding the
	// coalesced Initial. A truncated ACK may use less than its reservation.
	inFlight := conn.sent.onPacketSent(packet, now, isRetransmittable(packet), true)

	if packet.encryptionLevel == handshake {
		conn.handshakePacketSent = true
	}
	if packet.encryptionLevel == application {
		if conn.lowestPacketSentInCurrentKeyPhase == noPacketNumber {
			conn.lowestPacketSentInCurrentKeyPhase = packetNumber
		}
		if !termination {
			if err := conn.maybeHandleAEADConfidentialityLimits(packet); err != nil {
				return err
			}
		}
	}
	if inFlight || conn.retransmissionAlarm.IsZero() {
		conn.setRetransmissionAlarm(now)
	}
	conn.setPingAlarm(now)
	conn.retirePeerIssuedConnectionIDsNoLongerOnPath()
	conn.creator.updatePacketNumberLength(conn.sent.leastPacketAwaitedByPeer(conn.encryptionLevel), conn.sent.estimateMaxPacketsInFlight(conn.maxPacketLength()))

	conn.sent.stats.recordSentPacket(packet, encryptedLength)
	return nil
}

func (conn *quicConnection) coalesceSerializedPacket(p *packetBuilder) error {
	c := &conn.coalescedPacket
	if c.maybeCoalescePacket(p, uint16(conn.maxPacketLength())) {
		return nil
	}
	// A soft length limit may be lifted for an empty packet. Flush the
	// previous datagram before retrying with the actual encrypted length.
	flushed, err := conn.flushCoalescedPacket()
	if err != nil {
		return err
	}
	if len(flushed) > 0 {
		conn.bufferedPackets.PushBack(flushed)
	}
	*c = coalescedPacket{limit: uint16(conn.maxPacketLength()), buffer: make([]byte, conn.maxPacketLength())}
	// v154 sets only WriteResult.error_code if the retry fails. Its
	// status stays WRITE_STATUS_OK and WritePacket continues accounting.
	_ = c.maybeCoalescePacket(p, uint16(conn.maxPacketLength()))
	return nil
}

func (conn *quicConnection) bufferSerializedPacket(packet *serializedPacket) {
	c := &conn.coalescedPacket
	// Preserve the order of a preceding direct write still held by the
	// outer flusher. Each queued datagram owns its ciphertext.
	if c.direct != nil {
		conn.bufferedPackets.PushBack(bytes.Clone(c.direct))
		c.direct, c.length = nil, 0
	}
	conn.bufferedPackets.PushBack(bytes.Clone(packet.encryptedBuffer))
}

func (stats *quicConnectionStats) recordSentPacket(packet *serializedPacket, encryptedLength uint64) {
	stats.bytesSent += encryptedLength
	stats.packetsSent++
	if packet.hasAckECN {
		stats.numAckFramesSentWithECN++
	}
	if packet.transmissionType != notRetransmission {
		if encryptedLength >= packet.bytesNotRetransmitted {
			stats.bytesRetransmitted += encryptedLength - packet.bytesNotRetransmitted
		}
		stats.packetsRetransmitted++
	}
}

func isRetransmittable(packet *serializedPacket) bool {
	return packet.transmissionType != notRetransmission || len(packet.retransmittableFrames) != 0
}

func isTerminationPacket(packet *serializedPacket) bool {
	for _, frame := range packet.retransmittableFrames {
		if frame.typ == fConnectionClose || frame.typ == fApplicationClose {
			return true
		}
	}
	return false
}

func (conn *quicConnection) getEncryptionLevelToSendPingForSpace(space packetNumberSpace) encryptionLevel {
	switch space {
	case initialData:
		return initial
	case handshakeData:
		return handshake
	case applicationData:
		return conn.framer.getEncryptionLevelToSendApplicationData()
	default:
		return levelCount
	}
}

func (conn *quicConnection) sendPingAtLevel(level encryptionLevel, writer *chromiumPacketWriter, dst []byte, now time.Time) error {
	if !encryptionLevelIsValid(level) || conn.framer.encrypter[level] == nil {
		return nil
	}
	defer conn.scopedEncryptionLevelContext(level).restore()
	flusher := conn.scopedPacketFlusher(dst, now)
	// PING bypasses ShouldGeneratePacket. A blocked writer still queues
	// the protected datagram in order and starts the retransmission timer.
	flusher.sendingPing = true
	p := flusher.packetForData(level, notRetransmission)
	flusher.sendingPing = false
	if p != nil {
		conn.sendControlFrame(p, quicFrame{typ: fPing})
	}
	return flusher.submit(writer)
}

// An Initial or Handshake retransmission may give the peer enough
// CRYPTO data to derive its next decrypter. Fill spare space with
// outstanding data from that higher number space.
func (conn *quicConnection) maybeCoalescePacketOfHigherSpace(now time.Time) {
	c := &conn.coalescedPacket
	if conn.err != nil || !c.hasSoftMaxPacketLength() {
		return
	}
	if conn.fillCoalescedPacket {
		return
	}
	for _, retransmissionLevel := range []encryptionLevel{initial, handshake} {
		coalescedLevel := handshake
		if retransmissionLevel == handshake {
			coalescedLevel = application
		}
		if c.containsPacketOfEncryptionLevel(retransmissionLevel) &&
			c.transmissionTypeOfPacket(retransmissionLevel) != notRetransmission &&
			conn.framer.encrypter[coalescedLevel] != nil &&
			!c.containsPacketOfEncryptionLevel(coalescedLevel) {
			conn.fillCoalescedPacket = true
			conn.sent.retransmitDataOfSpaceIfAny(getPacketNumberSpace(coalescedLevel), now)
			conn.fillCoalescedPacket = false
		}
	}
}

func (conn *quicConnection) flushCoalescedPacket() ([]byte, error) {
	c := &conn.coalescedPacket
	defer c.clear()
	if c.direct != nil {
		return c.direct, nil
	}
	if c.containsPacketOfEncryptionLevel(initial) && conn.framer.encrypter[initial] == nil {
		c.neuterInitialPacket()
	}
	if c.length == 0 {
		return nil, nil
	}
	dst := c.buffer
	if len(dst) < int(c.limit) {
		// A path MTU increase may exceed the previously borrowed buffer.
		dst = make([]byte, c.limit)
	}
	wire, err := conn.creator.serializeCoalescedPacket(c, dst)
	if err != nil {
		conn.silent = true
		return nil, err
	}
	paddingSize := uint64(len(wire)) - minBytes(uint64(len(wire)), uint64(c.length))
	if !conn.bufferedPackets.Empty() || conn.writer != nil && conn.writer.isWriteBlocked() && !conn.sendingConnectionClose {
		conn.bufferedPackets.PushBack(bytes.Clone(wire))
		wire = nil
	}
	if paddingSize > 0 {
		conn.sent.stats.bytesSent += paddingSize
		if c.initialPacket != nil && c.initialPacket.transmissionType != notRetransmission {
			conn.sent.stats.bytesRetransmitted += paddingSize
		}
	}
	return wire, nil
}

// The UDP writer drains these datagrams after releasing the session lock.
func (conn *quicConnection) sendConnectionClosePacket(e *ConnectionError, dst []byte, now time.Time) [][]byte {
	conn.sendingConnectionClose = true
	defer func() { conn.sendingConnectionClose = false }()
	conn.coalescedPacket.clear()
	conn.clearQueuedPackets()
	flusher := conn.scopedPacketFlusher(dst, now)
	defer flusher.clear()

	c := flusher.coalesced
	p := flusher.current
	for _, level := range []encryptionLevel{initial, handshake, earlyData, application} {
		if conn.framer.encrypter[level] == nil {
			continue
		}
		scope := conn.scopedEncryptionLevelContext(level)
		if p.framer == nil {
			var ok bool
			*p, ok = conn.startPacket(level, int(c.limit)-int(c.length))
			if !ok {
				*p, _ = conn.startPacket(level, int(c.limit))
			}
		}
		p.delegate, p.now = conn, now
		// RFC 9000 section 12.4 excludes ACK in 0-RTT.
		space := getPacketNumberSpace(conn.encryptionLevel)
		if e.internal != qPacketWriteError && level != earlyData && !conn.received.isAckFrameEmpty(space) && !p.hasAck {
			p.flushAckFrame(conn.getUpdatedAckFrame(now))
		}
		frame := quicFrame{typ: fConnectionClose, close: e}
		if e.Application {
			frame.typ = fApplicationClose
			if level == initial || level == handshake {
				// RFC 9000 section 10.2.3 replaces application errors before 0-RTT.
				frame = quicFrame{typ: fConnectionClose, close: &ConnectionError{Code: 0xc, internal: qIETFGQUICErrorMissing}}
			}
		}
		flushed := p.consumeRetransmittableControlFrame(frame) && flusher.flushCurrentPacket()
		scope.restore()
		if !flushed {
			break
		}
	}
	wire, err := conn.flushCoalescedPacket()
	// The async writer takes ownership once, after all levels are flushed.
	var datagrams [][]byte
	for !conn.bufferedPackets.Empty() {
		datagrams = append(datagrams, conn.writeQueuedPackets())
	}
	if err == nil && len(wire) > 0 {
		datagrams = append(datagrams, wire)
	}
	return datagrams
}

func (conn *quicConnection) hasQueuedPackets() bool { return !conn.bufferedPackets.Empty() }

func (conn *quicConnection) clearQueuedPackets() { conn.bufferedPackets.Clear() }
