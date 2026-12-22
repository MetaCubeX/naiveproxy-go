// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

func (conn *quicConnection) getFlowControlSendWindowSize(id uint32) uint64 {
	return conn.visitor.getFlowControlSendWindowSize(id)
}

func (conn *quicConnection) hasQueuedPackets() bool { return !conn.bufferedPackets.Empty() }
func (conn *quicConnection) clearQueuedPackets()    { conn.bufferedPackets.Clear() }

func (conn *quicConnection) getUpdatedAckFrame() quicFrame {
	return conn.uberReceivedPacketManager.getUpdatedAckFrame(getPacketNumberSpace(conn.encryptionLevel), conn.clock.approximateNow())
}

func (conn *quicConnection) handleWriteBlocked() bool {
	// Chromium's session does not install an OnWriteBlocked visitor.
	return conn.writer.isWriteBlocked()
}

func (conn *quicConnection) sendCryptoData(level encryptionLevel, writeLength, offset uint64) (uint64, interval) {
	if writeLength == 0 {
		return 0, interval{}
	}
	flusher := conn.scopedPacketFlusher()
	if flusher.active {
		defer flusher.flush()
	}
	return conn.packetCreator.consumeCryptoData(level, writeLength, offset)
}

func (conn *quicConnection) sendStreamData(id uint32, writeLength, offset uint64, fin bool) (uint64, bool) {
	if !fin && writeLength == 0 {
		return 0, false
	}
	flusher := conn.scopedPacketFlusher()
	if flusher.active {
		defer flusher.flush()
	}
	return conn.packetCreator.consumeData(id, writeLength, offset, fin)
}

func (conn *quicConnection) sendControlFrame(frame quicFrame) bool {
	p := &conn.packetCreator
	level := conn.encryptionLevel
	if (level == initial || level == handshake) && frame.typ != framePing {
		return false
	}
	flusher := conn.scopedPacketFlusher()
	if flusher.active {
		defer flusher.flush()
	}
	if !conn.packetCreator.consumeRetransmittableControlFrame(frame) {
		return false
	}
	if frame.typ == framePing {
		p.flushCurrentPacket()
		conn.stats.pingFramesSent++
	}
	if frame.typ == frameBlocked {
		conn.stats.blockedFramesSent++
	}
	return true
}

func (conn *quicConnection) onStreamReset(id uint32, code RstStreamErrorCode) {
	if code == rStreamNoError {
		return
	}
	if conn.packetCreator.hasPendingStreamFramesOfStream(id) {
		flusher := conn.scopedPacketFlusher()
		conn.packetCreator.flushCurrentPacket()
		flusher.flush()
	}
}

func (conn *quicConnection) onCanWrite() {
	if !conn.connected() {
		return
	}
	if conn.writer.isWriteBlocked() {
		conn.closeConnection(qInternalError, "Writer is blocked while calling OnCanWrite.", sendConnectionClosePacket)
		return
	}
	flusher := conn.scopedPacketFlusher()
	defer flusher.flush()
	conn.writeQueuedPackets()
	ackTimeout := conn.uberReceivedPacketManager.getEarliestAckTimeout()
	if !ackTimeout.IsZero() && !ackTimeout.After(conn.clock.approximateNow()) {
		conn.sendAllPendingAcks()
	}
	if !conn.canWrite(hasRetransmittableData) {
		return
	}
	conn.visitor.onCanWrite()
	if conn.visitor.willingAndAbleToWrite() && !conn.sendAlarm().isSet() && conn.canWrite(hasRetransmittableData) {
		conn.sendAlarm().set(conn.clock.approximateNow())
	}
}

func (conn *quicConnection) writeIfNotBlocked() {
	if conn.framer.isProcessingPacket {
		return
	}
	if conn.isMissingDestinationConnectionID() {
		return
	}
	if !conn.handleWriteBlocked() {
		conn.onCanWrite()
	}
}

func (conn *quicConnection) writeQueuedPackets() {
	for !conn.bufferedPackets.Empty() {
		if conn.handleWriteBlocked() {
			break
		}
		packet := *conn.bufferedPackets.Front()
		status := conn.sendPacketToWriter(packet, conn.writer)
		if status == writeStatusOK || status == writeStatusBlockedDataBuffered {
			conn.bufferedPackets.PopFront()
		}
		if isWriteBlockedStatus(status) {
			break
		}
	}
}

func (conn *quicConnection) isMissingDestinationConnectionID() bool {
	return conn.peerIssuedCIDManager.activeConnectionIDLimit != 0 && conn.packetCreator.serverConnectionID.isEmpty()
}

// Only the default path uses the packet creator. Probes use their own
// writer. QuicConnection does not consult the handshake argument.
func (conn *quicConnection) shouldGeneratePacket(retransmittable, handshake bool) bool {
	if conn.isMissingDestinationConnectionID() {
		return false
	}
	return conn.canWrite(retransmittable)
}

func (conn *quicConnection) maybeBundleOpportunistically(transmissionType transmissionType) {
	p := &conn.packetCreator
	if transmissionType == notRetransmission && conn.visitor.application != nil {
		conn.visitor.application.MaybeBundleOpportunistically()
	}
	if conn.encryptionLevel == earlyData || p.packet.hasAck || !conn.canWrite(noRetransmittableData) {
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
	updatedAckFrame := conn.getUpdatedAckFrame()
	if !conn.packetCreator.flushAckFrame(updatedAckFrame) {
		// A full packet can consume the last write opportunity while the
		// previous datagram is still in flight. Leave this ACK pending.
		*m = saved
		conn.ackAlarm().update(alarm, 0)
	}
}

func (conn *quicConnection) canWrite(retransmittable bool) bool {
	if !conn.connected() {
		return false
	}
	if conn.isMissingDestinationConnectionID() {
		return false
	}
	if conn.framer.encrypter[initial] != nil && conn.framer.isProcessingPacket {
		return false
	}
	if conn.fillCoalescedPacket {
		return conn.packetCreator.hasSoftMaxPacketLength()
	}
	if conn.sentPacketManager.pendingTimerTransmissionCount > 0 {
		return true
	}
	if conn.handleWriteBlocked() {
		return false
	}
	if !retransmittable {
		return true
	}
	if conn.hasQueuedPackets() && conn.coalescedPacket.length == 0 {
		return false
	}
	// Two packets at the same level require separate datagrams.
	reserved := conn.coalescedPacket.containsPacketOfEncryptionLevel(conn.packetCreator.packet.encryptionLevel)
	if !conn.writer.canBufferPacket(reserved) {
		return false
	}
	if conn.sendAlarm().isSet() {
		return false
	}
	now := conn.clock.now()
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

// The Chromium packet writer does not support a future release time.
func (conn *quicConnection) calculatePacketSentTime() time.Time {
	return conn.clock.now()
}

func (conn *quicConnection) writePacket(packet *serializedPacket) bool {
	c := &conn.coalescedPacket
	if largest := conn.sentPacketManager.unackedPackets.largestSentPacket; largest != noPacketNumber && packet.packetNumber < largest {
		conn.closeConnection(qInternalError, "Packet written out of order.", sendConnectionClosePacket)
		return true
	}
	fate := packet.fate
	isTermination := isTerminationPacket(packet)
	packetNumber := packet.packetNumber
	encryptedLength := uint64(len(packet.encryptedBuffer))
	packetSendTime := conn.calculatePacketSentTime()
	status := writeStatusOK
	switch fate {
	case discardPacket:
		conn.stats.packetsDiscarded++
		return true
	case coalescePacket:
		if !c.maybeCoalescePacket(packet, uint16(conn.MaxPacketLength())) {
			// A soft length limit may have been lifted for an empty packet.
			// Flush the previous datagram before retrying the actual length.
			if !conn.flushCoalescedPacket() {
				return false
			}
			if !c.maybeCoalescePacket(packet, uint16(conn.MaxPacketLength())) {
				break
			}
		}
		if c.length < c.limit {
			conn.packetCreator.setSoftMaxPacketLength(int(c.limit - c.length))
		}
	case bufferPacket:
		conn.bufferPacket(packet.encryptedBuffer)
	case sendToWriter:
		conn.coalescingDone = true
		status = conn.sendPacketToWriter(packet.encryptedBuffer, conn.writer)
	}
	if status == writeStatusBlocked {
		conn.bufferPacket(packet.encryptedBuffer)
	}
	if isRetransmittable(packet) && !isTermination {
		if !conn.blackholeDetector.isDetectionInProgress() {
			conn.blackholeDetector.restartDetection(conn.getPathDegradingDeadline(), conn.getNetworkBlackholeDeadline(), conn.getPathMTUReductionDeadline())
		}
		conn.idleNetworkDetector.onPacketSent(packetSendTime)
	}
	// OnPacketSent sees the actual protected length before padding the
	// coalesced Initial. A truncated ACK may use less than its reservation.
	inFlight := conn.sentPacketManager.onPacketSent(packet, packetSendTime, isRetransmittable(packet), true)

	if packet.encryptionLevel == handshake {
		conn.handshakePacketSent = true
	}
	if packet.encryptionLevel == application {
		if conn.lowestPacketSentInCurrentKeyPhase == noPacketNumber {
			conn.lowestPacketSentInCurrentKeyPhase = packetNumber
		}
		if !isTermination && conn.maybeHandleAEADConfidentialityLimits(packet) {
			return true
		}
	}
	if inFlight || !conn.retransmissionAlarm().isSet() {
		conn.setRetransmissionAlarm()
	}
	conn.setPingAlarm()
	conn.retirePeerIssuedConnectionIDsNoLongerOnPath()
	conn.packetCreator.updatePacketNumberLength(
		conn.sentPacketManager.leastPacketAwaitedByPeer(conn.encryptionLevel),
		conn.sentPacketManager.estimateMaxPacketsInFlight(conn.MaxPacketLength()))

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
	return true
}

func (conn *quicConnection) flushPackets(final bool) {
	if !conn.connected() || conn.handleWriteBlocked() {
		return
	}
	// Only a newly submitted closing batch gets a grace period. A write
	// already blocked when teardown starts must still be interrupted.
	if conn.writer.flush() == writeStatusBlockedDataBuffered {
		conn.writer.finalWrite = final
	}
}

func (conn *quicConnection) shouldDiscardPacket(level encryptionLevel) bool {
	if !conn.connected() {
		return true
	}
	if conn.encryptionLevel == application && level == initial {
		return true
	}
	return false
}

func (conn *quicConnection) getPacketBuffer() []byte {
	if !conn.coalescingDone {
		return nil
	}
	return conn.writer.getNextWriteLocation(conn.MaxPacketLength())
}

func (conn *quicConnection) onSerializedPacket(packet serializedPacket) {
	if packet.encryptedBuffer == nil {
		conn.closeConnection(qEncryptionFailure, "Serialized packet does not have an encrypted buffer.", silentClose)
		return
	}
	if len(packet.retransmittableFrames) == 0 {
		conn.consecutiveNonRetransmittable++
	} else {
		conn.consecutiveNonRetransmittable = 0
	}
	conn.sendOrQueuePacket(&packet)
}

func (conn *quicConnection) sendOrQueuePacket(packet *serializedPacket) {
	conn.writePacket(packet)
}

func (conn *quicConnection) onAckAlarm() {
	flusher := conn.scopedPacketFlusher()
	conn.sendAllPendingAcks()
	flusher.flush()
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

func (conn *quicConnection) sendPacketToWriter(packet []byte, writer *chromiumPacketWriter) writeStatus {
	return writer.writePacket(packet)
}

func (conn *quicConnection) sendConnectionClosePacket(e *ConnectionError) {
	defer conn.packetCreator.scopedPeerAddressContext(conn.defaultPath.clientConnectionID, conn.defaultPath.serverConnectionID).restore()
	flusher := conn.scopedPacketFlusher()
	defer flusher.flush()
	conn.coalescedPacket.clear()
	conn.clearQueuedPackets()

	p := &conn.packetCreator
	for _, level := range []encryptionLevel{initial, handshake, earlyData, application} {
		if conn.framer.encrypter[level] == nil {
			continue
		}
		scope := conn.scopedEncryptionLevelContext(level)
		space := getPacketNumberSpace(conn.encryptionLevel)
		// 0-RTT and 1-RTT share a packet number space. Only 1-RTT may
		// carry its ACK (RFC 9000 section 12.4).
		if e.internal != qPacketWriteError && level != earlyData && !conn.uberReceivedPacketManager.isAckFrameEmpty(space) && !p.packet.hasAck {
			conn.packetCreator.flushAckFrame(conn.getUpdatedAckFrame())
		}
		frame := e.quicFrame()
		if e.Application && (level == initial || level == handshake) {
			// QUICHE constructs the same frame at every level. Keep
			// application details out of Initial and Handshake packets
			// as required by RFC 9000 section 10.2.3.
			frame.connectionCloseFrame = &ConnectionError{Code: 0xc, internal: qIETFGQUICErrorMissing}
		}
		p.consumeRetransmittableControlFrame(frame)
		p.flushCurrentPacket()
		scope.restore()
	}
	conn.flushCoalescedPacket()
	// Discard close packets that could not be submitted on this path.
	conn.clearQueuedPackets()
}

func (conn *quicConnection) hasQueuedData() bool {
	return conn.packetCreator.hasPendingFrames() || !conn.bufferedPackets.Empty()
}

func isRetransmittable(packet *serializedPacket) bool {
	return packet.transmissionType != notRetransmission || len(packet.retransmittableFrames) != 0
}

func isTerminationPacket(packet *serializedPacket) bool {
	for _, frame := range packet.retransmittableFrames {
		if frame.typ == frameConnectionClose {
			return true
		}
	}
	return false
}

func (conn *quicConnection) sendConnectivityProbingPacket(probingWriter *chromiumPacketWriter) bool {
	if !conn.connected() || probingWriter == nil {
		return false
	}
	if probingWriter.isWriteBlocked() {
		return true
	}
	dst := probingWriter.getNextWriteLocation(maxOutgoingPacketSize)
	if dst == nil {
		return true
	}
	var payload pathFrameBuffer
	if err := conn.packetCreator.random.randBytes(payload[:]); err != nil {
		conn.closeWithError(err, silentClose)
		return false
	}
	packet, ok := conn.packetCreator.serializePathChallengeConnectivityProbingPacket(dst, payload)
	if !ok {
		conn.closeConnection(qFailedToSerializePacket, "Failed to encrypt connectivity probe", sendConnectionClosePacket)
		return false
	}
	return conn.writePacketUsingWriter(&packet, probingWriter, true)
}

func (conn *quicConnection) checkIfApplicationLimited() {
	if !conn.connected() {
		return
	}
	applicationLimited := conn.bufferedPackets.Empty() && !conn.visitor.willingAndAbleToWrite()
	if !applicationLimited {
		return
	}
	conn.sentPacketManager.onApplicationLimited()
}

func (conn *quicConnection) resetAckStates() {
	conn.ackAlarm().cancel()
	conn.uberReceivedPacketManager.resetAckStates(conn.encryptionLevel)
}

func (conn *quicConnection) maybeBundleCryptoDataWithAcks() {
	if conn.isHandshakeConfirmed() {
		return
	}
	space := handshakeData
	ackTimeout := conn.uberReceivedPacketManager.getAckTimeout(space)
	if ackTimeout.IsZero() || (ackTimeout.After(conn.clock.approximateNow()) && ackTimeout.After(conn.uberReceivedPacketManager.getEarliestAckTimeout())) {
		return
	}
	if conn.coalescedPacket.length > 0 {
		return
	}
	if !conn.framer.hasAnEncrypterForSpace(space) {
		return
	}
	conn.sentPacketManager.retransmitDataOfSpaceIfAny(space)
}

func (conn *quicConnection) sendAllPendingAcks() {
	conn.ackAlarm().cancel()
	conn.maybeBundleCryptoDataWithAcks()
	if conn.visitor.application != nil {
		conn.visitor.application.MaybeBundleOpportunistically()
	}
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
		if ackTimeout.After(conn.clock.approximateNow()) && ackTimeout.After(earliestAckTimeout) {
			continue
		}
		level := getEncryptionLevelToSendAckOfSpace(space)
		scope := conn.scopedEncryptionLevelContext(level)
		if !conn.packetCreator.flushAckFrame(conn.uberReceivedPacketManager.getUpdatedAckFrame(space, conn.clock.approximateNow())) {
			scope.restore()
			break
		}
		conn.resetAckStates()
		scope.restore()
	}
	if !conn.connected() {
		return
	}
	if timeout := conn.uberReceivedPacketManager.getEarliestAckTimeout(); !timeout.IsZero() {
		conn.ackAlarm().update(timeout, alarmGranularity)
	}
	if conn.encryptionLevel != application || !conn.shouldBundleRetransmittableFrameWithAck() {
		return
	}
	conn.consecutiveNonRetransmittable = 0
	if conn.packetCreator.hasPendingRetransmittableFrames() || conn.visitor.willingAndAbleToWrite() {
		return
	}
	// A temporary ACK may already have been flushed. Prepare the
	// application packet for the visitor's synchronous control write.
	conn.visitor.onAckNeedsRetransmittableFrame()
}

func (conn *quicConnection) shouldBundleRetransmittableFrameWithAck() bool {
	// Naive's client does not enable kEACK for PTO ACKs.
	return conn.consecutiveNonRetransmittable >= maxConsecutiveNonRetransmittablePackets
}

// An Initial or Handshake retransmission may give the peer enough
// CRYPTO data to derive its next decrypter. Fill spare space with
// outstanding data from that higher number space.
func (conn *quicConnection) maybeCoalescePacketOfHigherSpace() {
	c := &conn.coalescedPacket
	if !conn.connected() || !conn.packetCreator.hasSoftMaxPacketLength() {
		return
	}
	// Keep earlier CRYPTO data ahead of higher-space retransmissions,
	// including when a flight spans multiple socket writes.
	if conn.fillCoalescedPacket || conn.visitor.hasPendingHandshake() {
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
			conn.sentPacketManager.retransmitDataOfSpaceIfAny(getPacketNumberSpace(coalescedLevel))
			conn.fillCoalescedPacket = false
		}
	}
}

func (conn *quicConnection) flushCoalescedPacket() bool {
	c := &conn.coalescedPacket
	defer c.clear()
	if !conn.connected() {
		return false
	}
	if c.containsPacketOfEncryptionLevel(initial) && conn.framer.encrypter[initial] == nil {
		c.neuterInitialPacket()
	}
	if c.length == 0 {
		// Dropping the only Initial skips SerializeCoalescedPacket.
		conn.packetCreator.removeSoftMaxPacketLength()
		return true
	}
	dst := conn.writer.getNextWriteLocation(int(c.limit))
	if dst == nil {
		dst = make([]byte, c.limit)
	}
	length := conn.packetCreator.serializeCoalescedPacket(c, dst)
	if length == 0 {
		conn.closeConnection(qFailedToSerializePacket, "Failed to serialize coalesced packet.", silentClose)
		return false
	}
	wire := dst[:length]
	paddingSize := uint64(len(wire)) - min(uint64(len(wire)), uint64(c.length))
	if !conn.bufferedPackets.Empty() || conn.handleWriteBlocked() {
		conn.bufferPacket(wire)
	} else {
		status := conn.sendPacketToWriter(wire, conn.writer)
		if status == writeStatusBlocked {
			conn.bufferPacket(wire)
		}
	}
	if paddingSize > 0 {
		conn.stats.bytesSent += paddingSize
		if c.initialPacket != nil && c.initialPacket.transmissionType != notRetransmission {
			conn.stats.bytesRetransmitted += paddingSize
		}
	}
	return true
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
	if !conn.bufferedPackets.Empty() || conn.handleWriteBlocked() {
		return bufferPacket
	}
	return sendToWriter
}

func (conn *quicConnection) sendPingAtLevel(level encryptionLevel) {
	if !encryptionLevelIsValid(level) || conn.framer.encrypter[level] == nil {
		return
	}
	defer conn.scopedEncryptionLevelContext(level).restore()
	flusher := conn.scopedPacketFlusher()
	// PING bypasses ShouldGeneratePacket. A blocked writer still queues
	// the protected datagram in order and starts the retransmission timer.
	conn.sendControlFrame(pingFrame{}.quicFrame())
	flusher.flush()
}
