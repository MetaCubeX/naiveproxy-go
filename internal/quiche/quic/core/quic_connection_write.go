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
	if conn.packetCreator.hasPendingStreamFramesOfStream(id) {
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
	if flusher.packetAtLevel(level) == nil {
		return 0, 0
	}
	substream := &conn.visitor.cryptoStream.substreams[getPacketNumberSpace(level)]
	return conn.packetCreator.consumeCryptoData(flusher, substream, writeLength, offset)
}

func (conn *quicConnection) sendStreamData(id uint32, writeLength, offset uint64, fin bool, fast *bool) (uint64, bool) {
	if !fin && writeLength == 0 {
		return 0, false
	}
	return conn.packetCreator.consumeData(id, writeLength, offset, fin, fast)
}

// The sequence may stage complete datagrams only while the writer owns
// a free batch slot. Keep the last slot for the outer packet flusher.
func (conn *quicConnection) startNextPacket(level encryptionLevel, now time.Time) bool {
	c := &conn.coalescedPacket
	w := conn.flusher.batchWriter
	if c.length == 0 || conn.fillCoalescedPacket || w == nil || w.isWriteBlocked() || !w.canBatchPacket() {
		return false
	}
	p := &conn.packetCreator.packet
	if c.direct != nil {
		w.appendPacket(c.direct)
		c.direct, c.length, c.limit = nil, 0, uint16(conn.maxPacketLength())
	} else {
		// An Initial is padded only when its entire datagram is known.
		// Copy the finished datagram before reusing the writer's buffer.
		buffer := c.buffer
		wire, err := conn.flushCoalescedPacket()
		c.buffer, c.limit = buffer, uint16(conn.maxPacketLength())
		if err != nil {
			p.err = err
			return false
		}
		if len(wire) == 0 {
			return false
		}
		w.appendPacket(wire)
	}
	*p = conn.packetCreator.startPacket(level, conn.packetCreator.packetNumberLength, int(c.limit))
	p.delegate, p.now = conn, now
	return true
}

func (conn *quicConnection) sendControlFrame(frame quicFrame) bool {
	p := &conn.packetCreator.packet
	level := p.encryptionLevel
	if (level == initial || level == handshake) && frame.typ != fPing {
		return false
	}
	if !conn.packetCreator.consumeRetransmittableControlFrame(frame) {
		return false
	}
	if frame.typ == fPing {
		if err := p.flushCurrentPacket(conn, p.now); err != nil {
			p.err = err
		}
		conn.stats.pingFramesSent++
	}
	if frame.typ == fDataBlocked || frame.typ == fStreamDataBlocked {
		conn.stats.blockedFramesSent++
	}
	return true
}

func (conn *quicConnection) sendPathResponse(dataBuffer []byte) bool {
	if conn.framer.encrypter[application] == nil {
		return false
	}
	if !conn.isDefaultPath() {
		var path *pathValidationContext
		if conn.isAlternativePath() {
			path = conn.visitor.migration.validator.path
		}
		return conn.writePathProbe(path, fPathResponse, dataBuffer, conn.lastReceivedPacketInfo.now)
	}
	if !conn.packetCreator.flusherAttached {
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
	if err := conn.packetCreator.random.randBytes(challenge[:]); err != nil {
		return nil, err
	}

	if len(dst) < conn.maxPacketLength() {
		return nil, newConnectionCloseFrame(qFailedToSerializePacket, 0, "Insufficient datagram capacity", 0)
	}
	packet, ok := conn.packetCreator.serializePathChallengeConnectivityProbingPacket(dst[:conn.maxPacketLength()], challenge[:])
	if !ok {
		return nil, newConnectionCloseFrame(qFailedToSerializePacket, 0, "Failed to encrypt connectivity probe", 0)
	}
	conn.sentPacketManager.onPacketSent(&packet, now, false, true)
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
		// Resume pending ACK and session callbacks after queued packets.
		flusher.clear()
		return wire, nil
	}
	conn.flusher.continuing = false
	if conn.probePending {
		flusher.clear()
		return conn.sendConnectivityProbingPacket(dst, now)
	}
	ackTimeout := conn.uberReceivedPacketManager.getEarliestAckTimeout()
	if expired(ackTimeout, now) {
		conn.sendAllPendingAcks(&flusher)
	}
	if !conn.canWrite(hasRetransmittableData, now) {
		conn.visitor.pauseStreamWrites()
		return flusher.flush()
	}
	conn.flusher.batchWriter = flusher.writer
	conn.visitor.onCanWrite(&flusher)
	// The rest of a synchronous stream write has not re-entered
	// QUICHE's blocked stream list.
	if !conn.flusher.continuing && len(conn.flusher.direct) == 0 &&
		conn.visitor.willingAndAbleToWrite() && !conn.sendAlarm().isSet() && conn.canWrite(hasRetransmittableData, now) {
		conn.sendAlarm().set(now)
	}
	return flusher.flush()
}

func (conn *quicConnection) hasQueuedData() bool {
	return conn.packetCreator.hasPendingFrames() || !conn.bufferedPackets.Empty()
}

// Take one datagram from the front of buffered_packets_ per submission.
func (conn *quicConnection) writeQueuedPackets() []byte {
	if conn.bufferedPackets.Empty() {
		return nil
	}
	wire := *conn.bufferedPackets.Front()
	conn.bufferedPackets.PopFront()
	return wire
}

func (conn *quicConnection) writeIfNotBlocked(now time.Time) error {
	if conn.framer.isProcessingPacket {
		return nil
	}
	if conn.isMissingDestinationConnectionID() {
		return nil
	}
	writer := conn.writer
	for writer != nil && !writer.isWriteBlocked() {
		// ProcessUdpPacket may already own a flusher. In that case its
		// final packet and any staged stream packets are one submission.
		if conn.packetCreator.flusherAttached && (conn.hasQueuedPackets() || conn.probePending) {
			return nil
		}
		wire, err := conn.onCanWrite(writer.buffer[:], now)
		if conn.packetCreator.flusherAttached {
			return err
		}
		// ConsumeData continues synchronously until the socket, pacing
		// or congestion control blocks the next datagram.
		if !writer.submitPacket(wire, err == nil && conn.flusher.continuing) {
			return err
		}
		now = time.Now()
	}
	return nil
}

func (conn *quicConnection) isMissingDestinationConnectionID() bool {
	return conn.peerIssuedCIDManager.activeConnectionIDLimit != 0 && conn.packetCreator.serverConnectionID.isEmpty()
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
	if conn.sentPacketManager.pendingTimerTransmissionCount > 0 {
		return true
	}
	// Flushing a previous datagram does not block filling the current one.
	if (conn.coalescedPacket.length == 0 && !conn.bufferedPackets.Empty()) || (conn.writer != nil && conn.writer.isWriteBlocked()) {
		return false
	}
	if !retransmittable {
		return true
	}
	if conn.sendAlarm().isSet() {
		return false
	}
	delay := conn.sentPacketManager.timeUntilSend(now)
	if delay == infiniteDuration {
		conn.sendAlarm().cancel()
		return false
	}
	if delay != 0 {
		conn.sendAlarm().update(now.Add(delay), alarmGranularity)
		return false
	}
	return true
}

func (conn *quicConnection) maybeBundleCryptoDataWithAcks(flusher *scopedPacketFlusher) {
	if conn.isHandshakeConfirmed() {
		return
	}
	space := handshakeData
	ackTimeout := conn.uberReceivedPacketManager.getAckTimeout(space)
	if ackTimeout.IsZero() || (ackTimeout.After(flusher.now) && ackTimeout.After(conn.uberReceivedPacketManager.getEarliestAckTimeout())) {
		return
	}
	if flusher.coalesced.length > 0 {
		return
	}
	if !conn.framer.hasAnEncrypterForSpace(space) {
		return
	}
	conn.sentPacketManager.retransmitDataOfSpaceIfAny(space, flusher.now)
}

func (conn *quicConnection) onAckAlarm(now time.Time) error {
	if conn.writer == nil || conn.writer.isWriteBlocked() {
		// OnCanWrite checks the ACK timeout again when the socket unblocks.
		return nil
	}
	flusher := conn.scopedPacketFlusher(nil, now)
	conn.sendAllPendingAcks(&flusher)
	return flusher.submit()
}

func (conn *quicConnection) sendAllPendingAcks(flusher *scopedPacketFlusher) {
	conn.ackAlarm().cancel()
	conn.maybeBundleCryptoDataWithAcks(flusher)
	conn.visitor.maybeBundleOpportunistically()
	earliestAckTimeout := conn.uberReceivedPacketManager.getEarliestAckTimeout()
	if earliestAckTimeout.IsZero() {
		return
	}
	for space := initialData; space <= applicationData; space++ {
		ackTimeout := conn.uberReceivedPacketManager.getAckTimeout(space)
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
		if flusher.packetAtLevel(level) == nil || !conn.packetCreator.flushAckFrame(conn.uberReceivedPacketManager.getUpdatedAckFrame(space, flusher.now)) {
			scope.restore()
			break
		}
		conn.resetAckStates()
		scope.restore()
	}
	if conn.err != nil {
		return
	}
	if timeout := conn.uberReceivedPacketManager.getEarliestAckTimeout(); !timeout.IsZero() {
		conn.ackAlarm().update(timeout, alarmGranularity)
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

func (conn *quicConnection) getUpdatedAckFrame(now time.Time) quicFrame {
	return conn.uberReceivedPacketManager.getUpdatedAckFrame(getPacketNumberSpace(conn.encryptionLevel), now)
}

func (conn *quicConnection) resetAckStates() {
	conn.ackAlarm().cancel()
	conn.uberReceivedPacketManager.resetAckStates(conn.encryptionLevel)
}

func (conn *quicConnection) maybeBundleOpportunistically(transmissionType transmissionType, now time.Time) {
	p := &conn.packetCreator.packet
	if transmissionType == notRetransmission {
		conn.visitor.maybeBundleOpportunistically()
	}
	if p.creator == nil || conn.encryptionLevel == earlyData || p.hasAck || !conn.canWrite(noRetransmittableData, now) {
		return
	}
	space := getPacketNumberSpace(conn.encryptionLevel)
	hasPendingAck := !conn.uberReceivedPacketManager.getAckTimeout(space).IsZero()
	if !hasPendingAck {
		return
	}
	m := &conn.uberReceivedPacketManager.receivedPacketManagers[space]
	saved, alarm := *m, conn.ackAlarm().deadline()
	conn.resetAckStates()
	updatedAckFrame := conn.getUpdatedAckFrame(now)
	if !conn.packetCreator.flushAckFrame(updatedAckFrame) {
		// A full packet can consume the last write opportunity while the
		// previous datagram is still in flight. Leave this ACK pending.
		*m = saved
		conn.ackAlarm().update(alarm, 0)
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
	conn.sentPacketManager.onApplicationLimited()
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
	if largest := conn.sentPacketManager.unackedPackets.largestSentPacket; largest != noPacketNumber && packet.packetNumber < largest {
		return newConnectionCloseFrame(qInternalError, 0, "Packet written out of order.", 0)
	}
	fate := packet.fate
	isTermination := isTerminationPacket(packet)
	packetNumber := packet.packetNumber
	encryptedLength := uint64(len(packet.encryptedBuffer))
	switch fate {
	case discardPacket:
		conn.stats.packetsDiscarded++
		return nil
	case coalescePacket:
		if !c.maybeCoalescePacket(p, uint16(conn.maxPacketLength())) {
			// A soft length limit may have been lifted for an empty packet.
			// Flush the previous datagram before retrying the actual length.
			flushed, err := conn.flushCoalescedPacket()
			if err != nil {
				return err
			}
			if len(flushed) > 0 {
				conn.bufferedPackets.PushBack(flushed)
			}
			// v154 sets only WriteResult.error_code if the retry fails.
			// Its status stays WRITE_STATUS_OK and accounting continues.
			_ = c.maybeCoalescePacket(p, uint16(conn.maxPacketLength()))
		}
	case bufferPacket:
		conn.bufferSerializedPacket(packet)
	case sendToWriter:
		conn.coalescingDone = true
		c.direct = packet.encryptedBuffer
		c.length = uint16(len(c.direct))
	}
	if isRetransmittable(packet) && !isTermination {
		if !conn.blackholeDetector.isDetectionInProgress() {
			conn.blackholeDetector.restartDetection(conn.getPathDegradingDeadline(now), conn.getNetworkBlackholeDeadline(now), conn.getPathMTUReductionDeadline(now))
		}
		conn.idleNetworkDetector.onPacketSent(now)
	}
	// OnPacketSent sees the actual protected length before padding the
	// coalesced Initial. A truncated ACK may use less than its reservation.
	inFlight := conn.sentPacketManager.onPacketSent(packet, now, isRetransmittable(packet), true)

	if packet.encryptionLevel == handshake {
		conn.handshakePacketSent = true
	}
	if packet.encryptionLevel == application {
		if conn.lowestPacketSentInCurrentKeyPhase == noPacketNumber {
			conn.lowestPacketSentInCurrentKeyPhase = packetNumber
		}
		if !isTermination {
			if err := conn.maybeHandleAEADConfidentialityLimits(packet); err != nil {
				return err
			}
		}
	}
	if inFlight || !conn.retransmissionAlarm().isSet() {
		conn.setRetransmissionAlarm(now)
	}
	conn.setPingAlarm(now)
	conn.retirePeerIssuedConnectionIDsNoLongerOnPath()
	conn.packetCreator.updatePacketNumberLength(
		conn.sentPacketManager.leastPacketAwaitedByPeer(conn.encryptionLevel),
		conn.sentPacketManager.estimateMaxPacketsInFlight(conn.maxPacketLength()))

	conn.stats.bytesSent += encryptedLength
	conn.stats.packetsSent++
	if packet.hasAckECN {
		conn.stats.numAckFramesSentWithECN++
	}
	bytesNotRetransmitted := packet.bytesNotRetransmitted
	if packet.transmissionType != notRetransmission {
		if encryptedLength >= bytesNotRetransmitted {
			conn.stats.bytesRetransmitted += encryptedLength - bytesNotRetransmitted
		}
		conn.stats.packetsRetransmitted++
	}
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

func (conn *quicConnection) sendPingAtLevel(level encryptionLevel, now time.Time) error {
	if !encryptionLevelIsValid(level) || conn.framer.encrypter[level] == nil {
		return nil
	}
	defer conn.scopedEncryptionLevelContext(level).restore()
	flusher := conn.scopedPacketFlusher(nil, now)
	// PING bypasses ShouldGeneratePacket. A blocked writer still queues
	// the protected datagram in order and starts the retransmission timer.
	flusher.sendingPing = true
	p := flusher.packetAtLevel(level)
	flusher.sendingPing = false
	if p != nil {
		conn.sendControlFrame(quicFrame{typ: fPing})
	}
	return flusher.submit()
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
			conn.sentPacketManager.retransmitDataOfSpaceIfAny(getPacketNumberSpace(coalescedLevel), now)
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
	wire, err := conn.packetCreator.serializeCoalescedPacket(c, dst)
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
		conn.stats.bytesSent += paddingSize
		if c.initialPacket != nil && c.initialPacket.transmissionType != notRetransmission {
			conn.stats.bytesRetransmitted += paddingSize
		}
	}
	return wire, nil
}

// The socket writer drains these datagrams outside the network sequence.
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
		if p.creator == nil {
			var ok bool
			*p, ok = conn.startPacket(level, int(c.limit)-int(c.length))
			if !ok {
				*p, _ = conn.startPacket(level, int(c.limit))
			}
		}
		p.delegate, p.now = conn, now
		// RFC 9000 section 12.4 excludes ACK in 0-RTT.
		space := getPacketNumberSpace(conn.encryptionLevel)
		if e.internal != qPacketWriteError && level != earlyData && !conn.uberReceivedPacketManager.isAckFrameEmpty(space) && !p.hasAck {
			conn.packetCreator.flushAckFrame(conn.getUpdatedAckFrame(now))
		}
		frame := quicFrame{typ: fConnectionClose, close: e}
		if e.Application {
			frame.typ = fApplicationClose
			if level == initial || level == handshake {
				// RFC 9000 section 10.2.3 replaces application errors before 0-RTT.
				frame = quicFrame{typ: fConnectionClose, close: &ConnectionError{Code: 0xc, internal: qIETFGQUICErrorMissing}}
			}
		}
		flushed := conn.packetCreator.consumeRetransmittableControlFrame(frame) && flusher.flushCurrentPacket()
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
