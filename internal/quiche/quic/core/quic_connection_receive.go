// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"time"
)

type undecryptablePacket struct {
	packet          []byte
	encryptionLevel encryptionLevel
	packetInfo      receivedPacketInfo
}

// QuicReceivedPacketInfo stores only the metadata needed while visiting
// authenticated frames. No receive buffer survives the call.
type receivedPacketInfo struct {
	// A connected socket identifies the address pair even if a queued
	// packet is decrypted after a different socket has delivered data.
	reader         *chromiumPacketReader
	validatedPath  *pathValidationContext
	receiptTime    time.Time
	length         uint64
	packetNumber   uint64
	decrypted      bool
	decryptedLevel encryptionLevel
	now            time.Time
}

func packetCanReplaceServerConnectionID(header *packetHeader) bool {
	return header.form == ietfLongHeaderPacket && header.version.isKnown() && header.version.isIETFQuic() &&
		(header.longPacketType == initialPacket || header.longPacketType == retryPacket)
}

func newServerConnectionIDMightBeValid(header *packetHeader, connectionIDAlreadyReplaced bool) bool {
	return header.form == ietfLongHeaderPacket && header.version.isKnown() && header.version.isIETFQuic() &&
		header.longPacketType == handshakePacket && !connectionIDAlreadyReplaced
}

func (conn *quicConnection) onError(framer *quicFramer) {
	if conn.err != nil || !conn.lastReceivedPacketInfo.decrypted {
		return
	}
	conn.closeConnection(framer.errorCode, framer.detailedError, sendConnectionClosePacket)
}

func (conn *quicConnection) onPacket() {
	conn.lastReceivedPacketInfo.decrypted = false
	conn.lastReceivedPacketInfo.validatedPath = nil
}

func (conn *quicConnection) onVersionNegotiationPacket(packet *versionNegotiationPacket) {
	if conn.versionNegotiated {
		return
	}
	for _, version := range packet.versions {
		if version == conn.framer.version {
			errorDetails := "Server already supports client's version " + parsedQuicVersionToString(conn.framer.version) + " and should have accepted the connection instead of sending {" + parsedQuicVersionVectorToString(packet.versions, ",", len(packet.versions)) + "}."
			conn.closeConnection(qInvalidVersionNegotiationPacket, errorDetails, silentClose)
			return
		}
	}
	conn.serverSupportedVersions = packet.versions
	supportedVersions := conn.framer.supportedVersions[:]
	errorDetails := "Client may support one of the versions in the server's list, but it's going to close the connection anyway. Supported versions: {" + parsedQuicVersionVectorToString(supportedVersions, ",", len(supportedVersions)) + "}, peer supported versions: {" + parsedQuicVersionVectorToString(packet.versions, ",", len(packet.versions)) + "}"
	// The proxy does not request kINVC.
	conn.closeConnection(qInvalidVersion, errorDetails, silentClose)
}

func (conn *quicConnection) onRetryPacket(newConnectionID connectionID, retryToken, retryIntegrityTag, retryWithoutTag []byte) {
	if !validateRetryIntegrityTag(conn.defaultPath.serverConnectionID, retryWithoutTag, retryIntegrityTag) {
		return
	}
	conn.framer.dropIncomingRetryPackets = true
	conn.stats.retryPacketProcessed = true
	if conn.originalDestinationConnectionID == nil {
		id := conn.defaultPath.serverConnectionID
		conn.originalDestinationConnectionID = &id
	}
	conn.retrySourceConnectionID = &newConnectionID
	conn.replaceInitialServerConnectionID(newConnectionID)
	conn.packetCreator.setRetryToken(retryToken)
	if err := conn.installInitialCrypters(conn.defaultPath.serverConnectionID); err != nil {
		conn.closeWithError(err, sendConnectionClosePacket)
		return
	}
	conn.sentPacketManager.markInitialPacketsForRetransmission()
}

func (conn *quicConnection) getOriginalDestinationConnectionID() connectionID {
	if conn.originalDestinationConnectionID != nil {
		return *conn.originalDestinationConnectionID
	}
	return conn.defaultPath.serverConnectionID
}

func (conn *quicConnection) validateServerConnectionID(header *packetHeader) bool {
	if header.form == ietfShortHeaderPacket {
		return true
	}
	serverConnectionID := header.getServerConnectionIDAsRecipient()
	if serverConnectionID == conn.defaultPath.serverConnectionID ||
		(conn.originalDestinationConnectionID != nil &&
			serverConnectionID == *conn.originalDestinationConnectionID) {
		return true
	}
	if packetCanReplaceServerConnectionID(header) {
		return true
	}
	if newServerConnectionIDMightBeValid(header, conn.serverConnectionIDReplacedByInitial) {
		return true
	}
	return false
}

func (conn *quicConnection) onUnauthenticatedPublicHeader(header *packetHeader) bool {
	if header.versionFlag && header.longPacketType == initialPacket {
		conn.framer.dropIncomingRetryPackets = true
	}
	if !conn.validateServerConnectionID(header) {
		conn.stats.packetsDropped++
		return false
	}
	clientConnectionID := header.getClientConnectionIDAsRecipient()
	if clientConnectionID == conn.defaultPath.clientConnectionID {
		return true
	}
	// This client does not issue additional connection IDs.
	conn.stats.packetsDropped++
	return false
}

func (conn *quicConnection) onUnauthenticatedHeader() bool {
	if conn.packetCreator.hasPendingFrames() {
		conn.closeConnection(qInternalError, "Pending frames must be serialized before incoming packets are processed.", sendConnectionClosePacket)
		return false
	}
	return true
}

func (conn *quicConnection) onDecryptedPacket(level encryptionLevel) {
	info := &conn.lastReceivedPacketInfo
	info.decryptedLevel = level
	info.decrypted = true
	conn.idleNetworkDetector.onPacketReceived(info.receiptTime)
	conn.visitor.onPacketDecrypted(level)
}

func (conn *quicConnection) onPacketHeader(header *packetHeader) bool {
	conn.stats.packetsDropped++
	if !conn.processValidatedPacket(header) {
		return false
	}
	info := &conn.lastReceivedPacketInfo
	conn.hasPathChallengeInCurrentPacket = false
	info.packetNumber = header.packetNumber
	conn.stats.packetsDropped--
	if conn.stats.firstDecryptedPacket == noPacketNumber {
		conn.stats.firstDecryptedPacket = info.packetNumber
	}
	conn.uberReceivedPacketManager.recordPacketReceived(info.decryptedLevel, header, info.receiptTime)
	return conn.err == nil
}

// The list of received frame types is used only by diagnostic output on
// IETF clients. Peer migration based on packet content is server-side.
func (conn *quicConnection) updatePacketContent() bool {
	return conn.err == nil
}

func (conn *quicConnection) onStreamFrame(frame quicFrame) bool {
	if !conn.updatePacketContent() {
		return false
	}
	conn.maybeUpdateAckTimeout()
	conn.visitor.onStreamFrame(frame, conn.lastReceivedPacketInfo.now)
	conn.stats.streamBytesReceived += uint64(frame.dataLength)
	return conn.err == nil
}

func (conn *quicConnection) onCryptoFrame(frame quicFrame) bool {
	if !conn.updatePacketContent() {
		return false
	}
	conn.maybeUpdateAckTimeout()
	conn.visitor.onCryptoFrame(frame)
	return conn.err == nil
}

func (conn *quicConnection) onAckFrameStart(largestAcked uint64, ackDelayTime time.Duration) bool {
	info := &conn.lastReceivedPacketInfo
	if conn.processingAckFrame {
		conn.closeConnection(qInvalidAckData, "Received a new ack while processing an ack frame.", sendConnectionClosePacket)
		return false
	}
	if !conn.updatePacketContent() {
		return false
	}
	if largest := conn.getLargestReceivedPacketWithAck(); largest != noPacketNumber && info.packetNumber <= largest {
		return true
	}
	if conn.sentPacketManager.unackedPackets.largestSentPacket == noPacketNumber ||
		largestAcked > conn.sentPacketManager.unackedPackets.largestSentPacket {
		conn.closeConnection(qInvalidAckData, "Largest observed too high.", sendConnectionClosePacket)
		return false
	}
	conn.processingAckFrame = true
	conn.sentPacketManager.onAckFrameStart(largestAcked, ackDelayTime, conn.idleNetworkDetector.timeOfLastReceivedPacket)
	return true
}

func (conn *quicConnection) onAckRange(start, end uint64) bool {
	if largest := conn.getLargestReceivedPacketWithAck(); largest != noPacketNumber && conn.lastReceivedPacketInfo.packetNumber <= largest {
		return true
	}
	conn.sentPacketManager.onAckRange(start, end)
	return true
}

func (conn *quicConnection) onAckFrameEnd(_ uint64, counts *ecnCounts) bool {
	info := &conn.lastReceivedPacketInfo
	if largest := conn.getLargestReceivedPacketWithAck(); largest != noPacketNumber && info.packetNumber <= largest {
		return true
	}
	oneRTTPacketWasAcked := conn.sentPacketManager.oneRTTPacketAcked
	result := conn.sentPacketManager.onAckFrameEnd(conn.idleNetworkDetector.timeOfLastReceivedPacket, info.decryptedLevel, counts)
	if result != packetsNewlyAcked && result != noPacketsNewlyAcked {
		return false
	}
	if !oneRTTPacketWasAcked && conn.sentPacketManager.oneRTTPacketAcked {
		conn.visitor.onOneRTTPacketAcknowledged(info.now)
	}
	if conn.sendAlarm().isSet() {
		conn.sendAlarm().cancel()
	}
	conn.setLargestReceivedPacketWithAck(info.packetNumber)
	conn.postProcessAfterAckFrame(result == packetsNewlyAcked)
	conn.processingAckFrame = false
	return conn.err == nil
}

func (conn *quicConnection) onPaddingFrame(frame quicFrame) bool {
	if !conn.updatePacketContent() {
		return false
	}
	return true
}

func (conn *quicConnection) onPingFrame(frame quicFrame) bool {
	if !conn.updatePacketContent() {
		return false
	}
	conn.maybeUpdateAckTimeout()
	return true
}

func (conn *quicConnection) onRSTStreamFrame(frame quicFrame) bool {
	if !conn.updatePacketContent() {
		return false
	}
	conn.maybeUpdateAckTimeout()
	conn.visitor.onRSTStream(frame, conn.lastReceivedPacketInfo.now)
	return conn.err == nil
}

func (conn *quicConnection) onStopSendingFrame(frame quicFrame) bool {
	if !conn.updatePacketContent() {
		return false
	}
	conn.maybeUpdateAckTimeout()
	conn.visitor.onStopSendingFrame(frame)
	return conn.err == nil
}

func (conn *quicConnection) onPathChallengeFrame(frame quicFrame) bool {
	if conn.hasPathChallengeInCurrentPacket {
		return true
	}
	if !conn.updatePacketContent() {
		return false
	}
	// Select the receiving path before scheduling the ACK. A change in
	// connection ID length can flush the packet pending on the old path.
	clientID, serverID := conn.findOnPathConnectionIDs(conn.lastReceivedPacketInfo.reader)
	defer conn.packetCreator.scopedPeerAddressContext(clientID, serverID).restore()
	if conn.err != nil {
		return false
	}
	conn.hasPathChallengeInCurrentPacket = true
	conn.maybeUpdateAckTimeout()
	conn.sendPathResponse(frame.data, conn.lastReceivedPacketInfo.reader, conn.lastReceivedPacketInfo.now)
	conn.stats.numConnectivityProbingReceived++
	return conn.err == nil
}

func (conn *quicConnection) onPathResponseFrame(frame quicFrame) bool {
	conn.stats.numPathResponseReceived++
	if !conn.updatePacketContent() {
		return false
	}
	conn.maybeUpdateAckTimeout()
	conn.pathValidator.onPathResponse(frame.data, conn.lastReceivedPacketInfo.reader)
	return conn.err == nil
}

func (conn *quicConnection) onConnectionCloseFrame(frame quicFrame) bool {
	if !conn.updatePacketContent() {
		return false
	}
	conn.closeWithError(frame.close, silentClose)
	return conn.err == nil
}

func (conn *quicConnection) onMaxStreamsFrame(frame quicFrame) bool {
	if !conn.updatePacketContent() {
		return false
	}
	conn.maybeUpdateAckTimeout()
	return conn.visitor.onMaxStreamsFrame(frame) && conn.err == nil
}

func (conn *quicConnection) onStreamsBlockedFrame(frame quicFrame) bool {
	if !conn.updatePacketContent() {
		return false
	}
	conn.maybeUpdateAckTimeout()
	return conn.visitor.onStreamsBlockedFrame(frame) && conn.err == nil
}

func (conn *quicConnection) onWindowUpdateFrame(frame quicFrame) bool {
	if !conn.updatePacketContent() {
		return false
	}
	conn.maybeUpdateAckTimeout()
	conn.visitor.onWindowUpdateFrame(frame)
	return conn.err == nil
}

func (conn *quicConnection) onNewConnectionIDFrameInner(frame newConnectionIDFrame) newConnectionIDResult {
	if conn.peerIssuedCIDManager.activeConnectionIDLimit == 0 {
		conn.closeConnection(qProtocolViolation, "Receives NEW_CONNECTION_ID while peer uses zero length connection ID", sendConnectionClosePacket)
		return newConnectionIDProtocolViolation
	}
	code, errorDetail, duplicateNewConnectionID := conn.peerIssuedCIDManager.onNewConnectionIDFrame(frame)
	if code != qNoError {
		conn.closeConnection(code, errorDetail, sendConnectionClosePacket)
		return newConnectionIDProtocolViolation
	}
	if duplicateNewConnectionID {
		return newConnectionIDDuplicateFrame
	}
	conn.maybeUpdateAckTimeout()
	return newConnectionIDOK
}

func (conn *quicConnection) onNewConnectionIDFrame(frame quicFrame) bool {
	if !conn.updatePacketContent() {
		return false
	}
	result := conn.onNewConnectionIDFrameInner(*frame.newID)
	if result == newConnectionIDProtocolViolation {
		return false
	}
	return true
}

func (conn *quicConnection) onRetireConnectionIDFrame(frame quicFrame) bool {
	if !conn.updatePacketContent() {
		return false
	}
	// This client never issues connection IDs.
	conn.closeConnection(qProtocolViolation, "Receives RETIRE_CONNECTION_ID while new connection ID is never issued", sendConnectionClosePacket)
	return false
}

func (conn *quicConnection) onNewTokenFrame(frame quicFrame) bool {
	if !conn.updatePacketContent() {
		return false
	}
	conn.maybeUpdateAckTimeout()
	conn.visitor.onNewTokenReceived(frame.data)
	return true
}

func (conn *quicConnection) onDatagramFrame(frame quicFrame) bool {
	if !conn.updatePacketContent() {
		return false
	}
	conn.maybeUpdateAckTimeout()
	if app := conn.visitor.application; app != nil {
		app.OnDatagramReceived(frame.data)
	}
	return conn.err == nil
}

func (conn *quicConnection) onHandshakeDoneFrame(frame quicFrame) bool {
	if !conn.updatePacketContent() {
		return false
	}
	conn.maybeUpdateAckTimeout()
	conn.visitor.onHandshakeDoneReceived(conn.lastReceivedPacketInfo.now)
	return conn.err == nil
}

// Neither ACK_FREQUENCY nor IMMEDIATE_ACK is negotiated by this client.
func (conn *quicConnection) onAckFrequencyFrame(frame quicFrame) bool {
	if !conn.updatePacketContent() {
		return false
	}
	return false
}

func (conn *quicConnection) onImmediateAckFrame(frame quicFrame) bool {
	if !conn.updatePacketContent() {
		return false
	}
	return false
}

func (conn *quicConnection) onBlockedFrame(frame quicFrame) bool {
	if !conn.updatePacketContent() {
		return false
	}
	conn.maybeUpdateAckTimeout()
	conn.stats.blockedFramesReceived++
	return conn.err == nil
}

func (conn *quicConnection) onPacketComplete() {
	if conn.err != nil {
		conn.clearLastFrames()
		return
	}
	if !conn.shouldLastPacketInstigateAcks {
		info := &conn.lastReceivedPacketInfo
		conn.uberReceivedPacketManager.maybeUpdateAckTimeout(false, info.decryptedLevel, info.packetNumber,
			info.receiptTime, info.now, &conn.sentPacketManager.rttStats)
	}
	conn.clearLastFrames()
	conn.closeIfTooManyOutstandingSentPackets()
}

func (conn *quicConnection) isValidStatelessResetToken(token []byte) bool {
	if conn.isDefaultPath(conn.lastReceivedPacketInfo.reader) {
		expected := conn.defaultPath.statelessResetToken
		return len(expected) == statelessResetTokenLength && subtle.ConstantTimeCompare(token, expected) == 1
	}
	if conn.isAlternativePath(conn.lastReceivedPacketInfo.reader) {
		expected := conn.alternativePath.statelessResetToken
		return len(expected) == statelessResetTokenLength && subtle.ConstantTimeCompare(token, expected) == 1
	}
	return false
}

func (conn *quicConnection) onAuthenticatedIETFStatelessResetPacket() {
	if !conn.isDefaultPath(conn.lastReceivedPacketInfo.reader) {
		if conn.isAlternativePath(conn.lastReceivedPacketInfo.reader) {
			conn.pathValidator.cancelPathValidation()
			conn.stats.numStatelessResetsOnAlternatePath++
		}
		return
	}
	e := newConnectionCloseFrame(qPublicReset, 0, "Received stateless reset.", 0)
	e.Remote = true
	conn.closeWithError(e, silentClose)
}

func (conn *quicConnection) clearLastFrames() {
	conn.shouldLastPacketInstigateAcks = false
}

func (conn *quicConnection) closeIfTooManyOutstandingSentPackets() {
	unacked := &conn.sentPacketManager.unackedPackets
	shouldClose := unacked.largestSentPacket != noPacketNumber && unacked.largestSentPacket > unacked.leastUnacked+maxTrackedPackets
	if shouldClose {
		errorDetails := fmt.Sprintf("More than %d outstanding, least_unacked: %d, packets_processed: %d, last_decrypted_packet_level: %s",
			maxTrackedPackets, unacked.leastUnacked, conn.stats.packetsProcessed, conn.lastReceivedPacketInfo.decryptedLevel)
		conn.closeConnection(qTooManyOutstandingSentPackets, errorDetails, sendConnectionClosePacket)
	}
}

func (conn *quicConnection) onCoalescedPacket(packet []byte) {
	conn.queueCoalescedPacket(packet)
}

func (conn *quicConnection) onUndecryptablePacket(packet []byte, decryptionLevel encryptionLevel, hasDecryptionKey bool) {
	if conn.encryptionLevel != application {
		conn.stats.undecryptablePacketsReceivedBeforeHandshakeComplete++
	}
	shouldEnqueue := conn.shouldEnqueueUndecryptablePacket(decryptionLevel, hasDecryptionKey)
	if shouldEnqueue {
		conn.queueUndecryptablePacket(packet, decryptionLevel)
	}
	if hasDecryptionKey {
		conn.stats.numFailedAuthenticationPacketsReceived++
		integrityLimit := conn.framer.decrypter[decryptionLevel].integrityLimit()
		if conn.stats.numFailedAuthenticationPacketsReceived >= integrityLimit {
			errorDetails := fmt.Sprintf("decrypter integrity limit reached: num_failed_authentication_packets_received=%d integrity_limit=%d",
				conn.stats.numFailedAuthenticationPacketsReceived, integrityLimit)
			conn.closeConnection(qAEADLimitReached, errorDetails, sendConnectionClosePacket)
		}
	}
}

func (conn *quicConnection) shouldEnqueueUndecryptablePacket(decryptionLevel encryptionLevel, hasDecryptionKey bool) bool {
	if hasDecryptionKey {
		return false
	}
	if conn.isHandshakeComplete() {
		return false
	}
	if len(conn.undecryptablePackets) >= conn.maxUndecryptablePackets {
		return false
	}
	if decryptionLevel == initial {
		return false
	}
	if decryptionLevel == earlyData {
		return false
	}
	return true
}

// The UDP connection is already bound to the peer. The protocol loop
// flushes writes after ProcessUdpPacket, including coalesced packets.
func (conn *quicConnection) processUDPPacket(reader *chromiumPacketReader, packet []byte, receipt, now time.Time) {
	if conn.err != nil {
		return
	}
	conn.lastReceivedPacketInfo = receivedPacketInfo{
		reader: reader, receiptTime: receipt, now: now, length: uint64(len(packet)), packetNumber: noPacketNumber,
	}
	// Each connected socket fixes the peer. The default local endpoint
	// changes only after successful path validation.
	if !conn.defaultPath.selfAddress.IsValid() {
		conn.defaultPath.selfAddress = socketAddress(conn.visitor.local)
	}
	conn.stats.bytesReceived += uint64(len(packet))
	conn.stats.packetsReceived++
	if conn.writer != nil {
		flusher := conn.scopedPacketFlusher(nil, now)
		defer flusher.finishReceive()
	}
	if !conn.framer.processPacket(packet) {
		conn.maybeProcessCoalescedPackets(now)
		return
	}
	conn.stats.packetsProcessed++
	if !conn.maybeProcessCoalescedPackets(now) {
		conn.maybeProcessUndecryptablePackets(now)
		conn.maybeSendInResponseToPacket(now)
	}
	conn.setPingAlarm(now)
	conn.retirePeerIssuedConnectionIDsNoLongerOnPath()
}

func (conn *quicConnection) maybeSendInResponseToPacket(now time.Time) {
	if conn.err != nil {
		return
	}
	if conn.isMissingDestinationConnectionID() {
		return
	}
	if conn.handleWriteBlocked() {
		return
	}
	// defer_send_in_response_to_packets_ is disabled for this client.
	conn.writeIfNotBlocked(now)
}

func (conn *quicConnection) replaceInitialServerConnectionID(newServerConnectionID connectionID) {
	if newServerConnectionID.isEmpty() {
		conn.peerIssuedCIDManager.retireConnectionIDAlarm.cancel()
		conn.peerIssuedCIDManager = peerIssuedConnectionIDManager{}
	} else if conn.peerIssuedCIDManager.activeConnectionIDLimit != 0 {
		conn.peerIssuedCIDManager.replaceConnectionID(conn.defaultPath.serverConnectionID, newServerConnectionID)
	} else {
		conn.peerIssuedCIDManager.initialize(newServerConnectionID, minNumOfActiveConnectionIDs,
			conn.alarmFactory, conn.visitor.onRetireConnectionIDAlarm)
	}
	conn.defaultPath.serverConnectionID = newServerConnectionID
	conn.packetCreator.setServerConnectionID(conn.defaultPath.serverConnectionID)
}

func (conn *quicConnection) processValidatedPacket(header *packetHeader) bool {
	if packetCanReplaceServerConnectionID(header) && header.sourceConnectionID != conn.defaultPath.serverConnectionID {
		if conn.serverConnectionIDReplacedByInitial {
			return false
		}
		conn.serverConnectionIDReplacedByInitial = true
		if conn.originalDestinationConnectionID == nil {
			id := conn.defaultPath.serverConnectionID
			conn.originalDestinationConnectionID = &id
		}
		conn.replaceInitialServerConnectionID(header.sourceConnectionID)
	}
	if !conn.validateReceivedPacketNumber(header.packetNumber) {
		return false
	}
	if !conn.versionNegotiated {
		conn.versionNegotiated = true
	}
	if conn.lastReceivedPacketInfo.length > conn.largestReceivedPacketSize {
		conn.largestReceivedPacketSize = conn.lastReceivedPacketInfo.length
	}
	return true
}

func (conn *quicConnection) validateReceivedPacketNumber(packetNumber uint64) bool {
	if !conn.uberReceivedPacketManager.isAwaitingPacket(conn.lastReceivedPacketInfo.decryptedLevel, packetNumber) {
		return false
	}
	return true
}

func (conn *quicConnection) queueUndecryptablePacket(packet []byte, decryptionLevel encryptionLevel) {
	for _, savedPacket := range conn.undecryptablePackets {
		if len(packet) > 0 && len(packet) == len(savedPacket.packet) && &packet[0] == &savedPacket.packet[0] {
			return
		}
	}
	conn.undecryptablePackets = append(conn.undecryptablePackets, undecryptablePacket{
		encryptionLevel: decryptionLevel, packet: bytes.Clone(packet), packetInfo: conn.lastReceivedPacketInfo,
	})
	conn.setRetransmissionAlarm(conn.lastReceivedPacketInfo.now)
}

func (conn *quicConnection) onProcessUndecryptablePacketsAlarm(now time.Time) {
	if conn.writer != nil {
		flusher := conn.scopedPacketFlusher(nil, now)
		defer flusher.finishReceive()
	}
	conn.maybeProcessUndecryptablePackets(now)
}

func (conn *quicConnection) maybeProcessUndecryptablePackets(now time.Time) {
	conn.processUndecryptablePacketsAlarm().cancel()
	if len(conn.undecryptablePackets) == 0 || conn.encryptionLevel == initial {
		return
	}

	for i := 0; conn.err == nil && i < len(conn.undecryptablePackets); {
		// A queued ACK can change while the next packet is parsed.
		conn.packetCreator.flushCurrentPacket()
		if conn.err != nil {
			return
		}
		packet := &conn.undecryptablePackets[i]
		conn.lastReceivedPacketInfo = packet.packetInfo
		conn.lastReceivedPacketInfo.now = now
		if conn.framer.processPacket(packet.packet) {
			conn.eraseUndecryptablePacket(i)
			conn.stats.packetsProcessed++
			continue
		}
		hasDecryptionKey := conn.framer.decrypter[packet.encryptionLevel] != nil
		if conn.framer.errorCode == qDecryptionFailure && conn.shouldEnqueueUndecryptablePacket(packet.encryptionLevel, hasDecryptionKey) {
			i++
			continue
		}
		conn.eraseUndecryptablePacket(i)
	}
	if conn.isHandshakeComplete() {
		conn.undecryptablePackets = nil
	}
	conn.setRetransmissionAlarm(now)
}

func (conn *quicConnection) eraseUndecryptablePacket(i int) {
	last := len(conn.undecryptablePackets) - 1
	copy(conn.undecryptablePackets[i:], conn.undecryptablePackets[i+1:])
	conn.undecryptablePackets[last] = undecryptablePacket{}
	conn.undecryptablePackets = conn.undecryptablePackets[:last]
}

func (conn *quicConnection) queueCoalescedPacket(packet []byte) {
	conn.receivedCoalescedPackets.PushBack(bytes.Clone(packet))
	conn.stats.numCoalescedPacketsReceived++
}

func (conn *quicConnection) maybeProcessCoalescedPackets(now time.Time) bool {
	processed := false
	for conn.err == nil && !conn.receivedCoalescedPackets.Empty() {
		// A queued ACK can change while the next packet is parsed.
		conn.packetCreator.flushCurrentPacket()
		if conn.err != nil {
			return processed
		}
		packet := *conn.receivedCoalescedPackets.Front()
		conn.receivedCoalescedPackets.PopFront()
		if conn.framer.processPacket(packet) {
			processed = true
			conn.stats.numCoalescedPacketsProcessed++
		}
	}
	if processed {
		conn.maybeProcessUndecryptablePackets(now)
		conn.maybeSendInResponseToPacket(now)
	}
	return processed
}

func (conn *quicConnection) postProcessAfterAckFrame(ackedNewPacket bool) {
	info := &conn.lastReceivedPacketInfo
	if !conn.packetCreator.packet.hasAck {
		space := getPacketNumberSpace(info.decryptedLevel)
		largestPacketPeerKnowsIsAcked := conn.sentPacketManager.getLargestPacketPeerKnowsIsAcked(info.decryptedLevel)
		if largestPacketPeerKnowsIsAcked != noPacketNumber {
			largestPacketPeerKnowsIsAcked++
		}
		conn.uberReceivedPacketManager.dontWaitForPacketsBefore(info.decryptedLevel, largestPacketPeerKnowsIsAcked)
		if conn.uberReceivedPacketManager.isAckFrameEmpty(space) {
			conn.uberReceivedPacketManager.resetAckStates(info.decryptedLevel)
			conn.closeConnection(qProtocolViolation, "Opportunistic ACK received", sendConnectionClosePacket)
			return
		}
	}
	conn.setRetransmissionAlarm(info.now)
	if ackedNewPacket {
		conn.onForwardProgressMade(info.now)
	} else if !conn.sentPacketManager.unackedPackets.hasInFlightPackets() && conn.blackholeDetector.isDetectionInProgress() {
		conn.blackholeDetector.stopDetection(false)
	}
}

func (conn *quicConnection) setLargestReceivedPacketWithAck(packetNumber uint64) {
	conn.largestSeenPacketsWithAck[getPacketNumberSpace(conn.lastReceivedPacketInfo.decryptedLevel)] = packetNumber
}

func (conn *quicConnection) getLargestReceivedPacketWithAck() uint64 {
	return conn.largestSeenPacketsWithAck[getPacketNumberSpace(conn.lastReceivedPacketInfo.decryptedLevel)]
}

func (conn *quicConnection) maybeUpdateAckTimeout() {
	info := &conn.lastReceivedPacketInfo
	if conn.shouldLastPacketInstigateAcks {
		return
	}
	conn.shouldLastPacketInstigateAcks = true
	conn.uberReceivedPacketManager.maybeUpdateAckTimeout(true, info.decryptedLevel, info.packetNumber,
		info.receiptTime, info.now, &conn.sentPacketManager.rttStats)
}
