// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"
	"crypto/subtle"
	"errors"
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

func (conn *quicConnection) onError(framer *quicFramer) error {
	if conn.err != nil || !conn.lastReceivedPacketInfo.decrypted {
		return nil
	}
	return newConnectionCloseFrame(framer.errorCode, 0, framer.detailedError, framer.currentFrameType)
}

func (conn *quicConnection) onPacket() {
	conn.lastReceivedPacketInfo.decrypted = false
}

func (conn *quicConnection) onVersionNegotiationPacket(packet *versionNegotiationPacket) error {
	if conn.versionNegotiated {
		return nil
	}
	for _, version := range packet.versions {
		if version == conn.framer.version {
			errorDetails := "Server already supports client's version " + parsedQuicVersionToString(conn.framer.version) + " and should have accepted the connection instead of sending {" + parsedQuicVersionVectorToString(packet.versions, ",", len(packet.versions)) + "}."
			conn.silent = true
			return newConnectionCloseFrame(qInvalidVersionNegotiationPacket, 0, errorDetails, 0)
		}
	}
	conn.serverSupportedVersions = packet.versions
	supportedVersions := conn.framer.supportedVersions[:]
	errorDetails := "Client may support one of the versions in the server's list, but it's going to close the connection anyway. Supported versions: {" + parsedQuicVersionVectorToString(supportedVersions, ",", len(supportedVersions)) + "}, peer supported versions: {" + parsedQuicVersionVectorToString(packet.versions, ",", len(packet.versions)) + "}"
	// The proxy does not request kINVC.
	conn.silent = true
	return newConnectionCloseFrame(qInvalidVersion, 0, errorDetails, 0)
}

func (conn *quicConnection) onRetryPacket(newConnectionID connectionID, retryToken, retryIntegrityTag, retryWithoutTag []byte) error {
	if !validateRetryIntegrityTag(conn.packetCreator.serverConnectionID, retryWithoutTag, retryIntegrityTag) {
		return nil
	}
	conn.framer.dropIncomingRetryPackets = true
	conn.stats.retryPacketProcessed = true
	if conn.originalDestinationConnectionID == nil {
		id := conn.packetCreator.serverConnectionID
		conn.originalDestinationConnectionID = &id
	}
	conn.retrySourceConnectionID = &newConnectionID
	conn.replaceInitialServerConnectionID(newConnectionID)
	conn.packetCreator.setRetryToken(retryToken)
	if err := conn.installInitialCrypters(conn.packetCreator.serverConnectionID); err != nil {
		return err
	}
	conn.sentPacketManager.markInitialPacketsForRetransmission()
	return nil
}

func (conn *quicConnection) getOriginalDestinationConnectionID() connectionID {
	if conn.originalDestinationConnectionID != nil {
		return *conn.originalDestinationConnectionID
	}
	return conn.packetCreator.serverConnectionID
}

func (conn *quicConnection) validateServerConnectionID(header *packetHeader) bool {
	if header.form == ietfShortHeaderPacket {
		return true
	}
	serverConnectionID := header.getServerConnectionIDAsRecipient()
	if serverConnectionID == conn.packetCreator.serverConnectionID ||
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
	if clientConnectionID == conn.packetCreator.clientConnectionID {
		return true
	}
	// This client does not issue additional connection IDs.
	conn.stats.packetsDropped++
	return false
}

func (conn *quicConnection) onUnauthenticatedHeader() error {
	if conn.packetCreator.hasPendingFrames() {
		return newConnectionCloseFrame(qInternalError, 0, "Pending frames must be serialized before incoming packets are processed.", 0)
	}
	return nil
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
	return true
}

// The list of received frame types is used only by diagnostic output on
// IETF clients. Peer migration based on packet content is server-side.
func (conn *quicConnection) updatePacketContent() bool {
	return conn.err == nil
}

func (conn *quicConnection) onStreamFrame(frame quicFrame) error {
	if !conn.updatePacketContent() {
		return conn.err
	}
	conn.maybeUpdateAckTimeout()
	err := conn.visitor.onStreamFrame(frame, conn.lastReceivedPacketInfo.now)
	conn.stats.streamBytesReceived += uint64(frame.dataLength)
	if err != nil {
		return err
	}
	return conn.err
}

func (conn *quicConnection) onCryptoFrame(frame quicFrame) error {
	if !conn.updatePacketContent() {
		return conn.err
	}
	conn.maybeUpdateAckTimeout()
	if err := conn.visitor.onCryptoFrame(frame); err != nil {
		return err
	}
	return conn.err
}

func (conn *quicConnection) onAckFrameStart(largestAcked uint64, ackDelayTime time.Duration) error {
	info := &conn.lastReceivedPacketInfo
	if conn.processingAckFrame {
		return newConnectionCloseFrame(qInvalidAckData, 0, "Received a new ack while processing an ack frame.", conn.framer.currentFrameType)
	}
	if !conn.updatePacketContent() {
		return conn.err
	}
	if largest := conn.getLargestReceivedPacketWithAck(); largest != noPacketNumber && info.packetNumber <= largest {
		return nil
	}
	if conn.sentPacketManager.unackedPackets.largestSentPacket == noPacketNumber ||
		largestAcked > conn.sentPacketManager.unackedPackets.largestSentPacket {
		return newConnectionCloseFrame(qInvalidAckData, 0, "Largest observed too high.", conn.framer.currentFrameType)
	}
	conn.processingAckFrame = true
	conn.sentPacketManager.onAckFrameStart(largestAcked, ackDelayTime, conn.idleNetworkDetector.timeOfLastReceivedPacket)
	return nil
}

func (conn *quicConnection) onAckRange(start, end uint64) bool {
	if largest := conn.getLargestReceivedPacketWithAck(); largest != noPacketNumber && conn.lastReceivedPacketInfo.packetNumber <= largest {
		return true
	}
	conn.sentPacketManager.onAckRange(start, end)
	return true
}

func (conn *quicConnection) onAckFrameEnd(_ uint64, counts *ecnCounts) error {
	info := &conn.lastReceivedPacketInfo
	if largest := conn.getLargestReceivedPacketWithAck(); largest != noPacketNumber && info.packetNumber <= largest {
		return nil
	}
	oneRTTPacketWasAcked := conn.sentPacketManager.oneRTTPacketAcked
	result := conn.sentPacketManager.onAckFrameEnd(conn.idleNetworkDetector.timeOfLastReceivedPacket, info.decryptedLevel, counts)
	if result != packetsNewlyAcked && result != noPacketsNewlyAcked {
		return newConnectionCloseFrame(qInvalidAckData, 0, "Error occurs when visitor finishes processing the ACK frame.", conn.framer.currentFrameType)
	}
	if !oneRTTPacketWasAcked && conn.sentPacketManager.oneRTTPacketAcked {
		conn.visitor.onOneRTTPacketAcknowledged(info.now)
	}
	if conn.sendAlarm().isSet() {
		conn.sendAlarm().cancel()
	}
	conn.setLargestReceivedPacketWithAck(info.packetNumber)
	err := conn.postProcessAfterAckFrame(result == packetsNewlyAcked)
	conn.processingAckFrame = false
	if err != nil {
		return err
	}
	return conn.err
}

func (conn *quicConnection) onPaddingFrame(frame quicFrame) error {
	if !conn.updatePacketContent() {
		return conn.err
	}
	return nil
}

func (conn *quicConnection) onPingFrame(frame quicFrame) error {
	if !conn.updatePacketContent() {
		return conn.err
	}
	conn.maybeUpdateAckTimeout()
	return nil
}

func (conn *quicConnection) onRSTStreamFrame(frame quicFrame) error {
	if !conn.updatePacketContent() {
		return conn.err
	}
	conn.maybeUpdateAckTimeout()
	if err := conn.visitor.onRSTStream(frame, conn.lastReceivedPacketInfo.now); err != nil {
		return err
	}
	return conn.err
}

func (conn *quicConnection) onStopSendingFrame(frame quicFrame) error {
	if !conn.updatePacketContent() {
		return conn.err
	}
	conn.maybeUpdateAckTimeout()
	if err := conn.visitor.onStopSendingFrame(frame); err != nil {
		return err
	}
	return conn.err
}

func (conn *quicConnection) onPathChallengeFrame(frame quicFrame) error {
	if conn.hasPathChallengeInCurrentPacket {
		return nil
	}
	if !conn.updatePacketContent() {
		return conn.err
	}
	conn.hasPathChallengeInCurrentPacket = true
	conn.maybeUpdateAckTimeout()
	if !conn.sendPathResponse(frame.data) {
		conn.deferPathResponseAfterMigration(frame.data)
	}
	conn.stats.numConnectivityProbingReceived++
	return conn.err
}

// v154 drops a reverse challenge when a preceding PATH_RESPONSE in
// this packet has promoted the socket but not yet unblocked its writer.
func (conn *quicConnection) deferPathResponseAfterMigration(data []byte) {
	if conn.err != nil || !conn.packetCreator.flusherAttached || conn.writer == nil ||
		!conn.writer.forceWriteBlocked || conn.writer.packet != nil {
		return
	}
	m := conn.visitor.migration
	if m == nil || m.receiving == nil || len(m.paths) == 0 {
		return
	}
	path := m.paths[len(m.paths)-1]
	if path.validated && path.reader == m.receiving && path.writer == conn.writer &&
		path.responsePacket == conn.lastReceivedPacketInfo.packetNumber && path.pendingResponse == nil {
		path.pendingResponse = bytes.Clone(data)
	}
}

func (conn *quicConnection) onPathResponseFrame(frame quicFrame) error {
	conn.stats.numPathResponseReceived++
	if !conn.updatePacketContent() {
		return conn.err
	}
	conn.maybeUpdateAckTimeout()
	if migration := conn.visitor.migration; migration != nil {
		migration.validator.onPathResponse(frame.data, migration.receiving)
	}
	return conn.err
}

func (conn *quicConnection) onConnectionCloseFrame(frame quicFrame) error {
	if !conn.updatePacketContent() {
		return conn.err
	}
	return frame.close
}

func (conn *quicConnection) onMaxStreamsFrame(frame quicFrame) error {
	if !conn.updatePacketContent() {
		return conn.err
	}
	conn.maybeUpdateAckTimeout()
	conn.visitor.onMaxStreamsFrame(frame)
	return conn.err
}

func (conn *quicConnection) onStreamsBlockedFrame(frame quicFrame) error {
	if !conn.updatePacketContent() {
		return conn.err
	}
	conn.maybeUpdateAckTimeout()
	if err := conn.visitor.onStreamsBlockedFrame(frame); err != nil {
		return err
	}
	return conn.err
}

func (conn *quicConnection) onWindowUpdateFrame(frame quicFrame) error {
	if !conn.updatePacketContent() {
		return conn.err
	}
	conn.maybeUpdateAckTimeout()
	if err := conn.visitor.onWindowUpdateFrame(frame); err != nil {
		return err
	}
	return conn.err
}

func (conn *quicConnection) onNewConnectionIDFrameInner(frame newConnectionIDFrame) error {
	if conn.peerIssuedCIDManager.activeConnectionIDLimit == 0 {
		return newConnectionCloseFrame(qProtocolViolation, 0, "Receives NEW_CONNECTION_ID while peer uses zero length connection ID", fNewConnectionID)
	}
	duplicateNewConnectionID, err := conn.peerIssuedCIDManager.onNewConnectionIDFrame(frame)
	if err != nil {
		return err
	}
	if duplicateNewConnectionID {
		return nil
	}
	conn.maybeUpdateAckTimeout()
	return nil
}

func (conn *quicConnection) onNewConnectionIDFrame(frame quicFrame) error {
	if !conn.updatePacketContent() {
		return conn.err
	}
	return conn.onNewConnectionIDFrameInner(*frame.newID)
}

func (conn *quicConnection) onRetireConnectionIDFrame(frame quicFrame) error {
	if !conn.updatePacketContent() {
		return conn.err
	}
	// This client never issues connection IDs.
	return newConnectionCloseFrame(qProtocolViolation, 0, "Receives RETIRE_CONNECTION_ID while new connection ID is never issued", frame.typ)
}

func (conn *quicConnection) onNewTokenFrame(frame quicFrame) error {
	if !conn.updatePacketContent() {
		return conn.err
	}
	conn.maybeUpdateAckTimeout()
	conn.visitor.onNewTokenReceived(frame.data)
	return nil
}

func (conn *quicConnection) onDatagramFrame(frame quicFrame) error {
	if !conn.updatePacketContent() {
		return conn.err
	}
	conn.maybeUpdateAckTimeout()
	if err := conn.visitor.onDatagramReceived(frame.data); err != nil {
		return err
	}
	return conn.err
}

func (conn *quicConnection) onHandshakeDoneFrame(frame quicFrame) error {
	if !conn.updatePacketContent() {
		return conn.err
	}
	conn.maybeUpdateAckTimeout()
	if err := conn.visitor.onHandshakeDoneReceived(conn.lastReceivedPacketInfo.now); err != nil {
		return err
	}
	return conn.err
}

// Returning false from a frame visitor ends this packet successfully.
// Neither ACK_FREQUENCY nor IMMEDIATE_ACK is negotiated by this client.
var stopPacketProcessing = errors.New("quic: visitor stopped processing packet")

func (conn *quicConnection) onAckFrequencyFrame(frame quicFrame) error {
	if !conn.updatePacketContent() {
		return conn.err
	}
	return stopPacketProcessing
}

func (conn *quicConnection) onImmediateAckFrame(frame quicFrame) error {
	if !conn.updatePacketContent() {
		return conn.err
	}
	return stopPacketProcessing
}

func (conn *quicConnection) onBlockedFrame(frame quicFrame) error {
	if !conn.updatePacketContent() {
		return conn.err
	}
	conn.maybeUpdateAckTimeout()
	conn.stats.blockedFramesReceived++
	return conn.err
}

func (conn *quicConnection) onPacketComplete() error {
	if conn.err != nil {
		conn.clearLastFrames()
		return conn.err
	}
	if !conn.shouldLastPacketInstigateAcks {
		info := &conn.lastReceivedPacketInfo
		conn.uberReceivedPacketManager.maybeUpdateAckTimeout(false, info.decryptedLevel, info.packetNumber,
			info.receiptTime, info.now, &conn.sentPacketManager.rttStats)
	}
	conn.clearLastFrames()
	return conn.closeIfTooManyOutstandingSentPackets()
}

func (conn *quicConnection) isValidStatelessResetToken(token []byte) bool {
	if conn.isDefaultPath() {
		return len(conn.peerResetToken) == 16 && subtle.ConstantTimeCompare(token, conn.peerResetToken) == 1
	}
	if conn.isAlternativePath() {
		alternative := &conn.visitor.migration.alternative
		return !alternative.connectionID.isEmpty() && subtle.ConstantTimeCompare(token, alternative.statelessResetToken[:]) == 1
	}
	return false
}

func (conn *quicConnection) onAuthenticatedIETFStatelessResetPacket() error {
	if !conn.isDefaultPath() {
		if conn.isAlternativePath() {
			conn.visitor.migration.validator.cancelPathValidation()
			conn.stats.numStatelessResetsOnAlternatePath++
		}
		return nil
	}
	e := newConnectionCloseFrame(qPublicReset, 0, "Received stateless reset.", 0)
	e.Remote = true
	return e
}

func (conn *quicConnection) clearLastFrames() {
	conn.shouldLastPacketInstigateAcks = false
}

func (conn *quicConnection) closeIfTooManyOutstandingSentPackets() error {
	unacked := &conn.sentPacketManager.unackedPackets
	shouldClose := unacked.largestSentPacket != noPacketNumber && unacked.largestSentPacket > unacked.leastUnacked+maxTrackedPackets
	if shouldClose {
		errorDetails := fmt.Sprintf("More than %d outstanding, least_unacked: %d, packets_processed: %d, last_decrypted_packet_level: %s",
			maxTrackedPackets, unacked.leastUnacked, conn.stats.packetsProcessed, conn.lastReceivedPacketInfo.decryptedLevel)
		return newConnectionCloseFrame(qTooManyOutstandingSentPackets, 0, errorDetails, 0)
	}
	return nil
}

func (conn *quicConnection) onCoalescedPacket(packet []byte) {
	conn.queueCoalescedPacket(packet)
}

func (conn *quicConnection) onUndecryptablePacket(packet []byte, decryptionLevel encryptionLevel, hasDecryptionKey bool) error {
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
			return newConnectionCloseFrame(qAEADLimitReached, 0, errorDetails, 0)
		}
	}
	return nil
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
func (conn *quicConnection) processUDPPacket(packet []byte, receipt, now time.Time) (err error) {
	if conn.err != nil {
		return nil
	}
	conn.lastReceivedPacketInfo = receivedPacketInfo{
		receiptTime: receipt, now: now, length: uint64(len(packet)), packetNumber: noPacketNumber,
	}
	// Each connected socket fixes the peer. The default local endpoint
	// changes only after successful path validation.
	if !conn.selfAddress.IsValid() {
		conn.selfAddress = socketAddress(conn.visitor.local)
	}
	conn.stats.bytesReceived += uint64(len(packet))
	conn.stats.packetsReceived++
	if conn.writer != nil && conn.bufferedPackets.Empty() && !conn.probePending {
		flusher := conn.scopedPacketFlusher(nil, now)
		defer func() { err = flusher.finishReceive(err) }()
	}
	processed, err := conn.framer.processPacket(packet)
	if err != nil {
		return err
	}
	if !processed {
		_, err := conn.maybeProcessCoalescedPackets(now)
		return err
	}
	conn.stats.packetsProcessed++
	processed, err = conn.maybeProcessCoalescedPackets(now)
	if err != nil {
		return err
	}
	if !processed {
		if err := conn.maybeProcessUndecryptablePackets(now); err != nil {
			return err
		}
		if err := conn.maybeSendInResponseToPacket(now); err != nil {
			return err
		}
	}
	conn.setPingAlarm(now)
	conn.retirePeerIssuedConnectionIDsNoLongerOnPath()
	return nil
}

func (conn *quicConnection) maybeSendInResponseToPacket(now time.Time) error {
	if conn.err != nil {
		return nil
	}
	if conn.isMissingDestinationConnectionID() {
		return nil
	}
	if conn.writer == nil || conn.writer.isWriteBlocked() {
		return nil
	}
	// defer_send_in_response_to_packets_ is disabled for this client.
	return conn.writeIfNotBlocked(now)
}

func (conn *quicConnection) replaceInitialServerConnectionID(newServerConnectionID connectionID) {
	if newServerConnectionID.isEmpty() {
		conn.peerIssuedCIDManager.retireConnectionIDAlarm.cancel()
		conn.peerIssuedCIDManager = peerIssuedConnectionIDManager{}
	} else if conn.peerIssuedCIDManager.activeConnectionIDLimit != 0 {
		conn.peerIssuedCIDManager.replaceConnectionID(conn.packetCreator.serverConnectionID, newServerConnectionID)
	} else {
		conn.peerIssuedCIDManager.initialize(newServerConnectionID, minNumOfActiveConnectionIDs,
			conn.alarmFactory, conn.visitor.onRetireConnectionIDAlarm)
	}
	conn.packetCreator.setServerConnectionID(newServerConnectionID)
}

func (conn *quicConnection) processValidatedPacket(header *packetHeader) bool {
	if packetCanReplaceServerConnectionID(header) && header.sourceConnectionID != conn.packetCreator.serverConnectionID {
		if conn.serverConnectionIDReplacedByInitial {
			return false
		}
		conn.serverConnectionIDReplacedByInitial = true
		if conn.originalDestinationConnectionID == nil {
			id := conn.packetCreator.serverConnectionID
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

func (conn *quicConnection) onProcessUndecryptablePacketsAlarm(now time.Time) error {
	if conn.writer == nil || !conn.bufferedPackets.Empty() || conn.probePending {
		return conn.maybeProcessUndecryptablePackets(now)
	}
	flusher := conn.scopedPacketFlusher(nil, now)
	err := conn.maybeProcessUndecryptablePackets(now)
	return flusher.finishReceive(err)
}

func (conn *quicConnection) maybeProcessUndecryptablePackets(now time.Time) error {
	conn.processUndecryptablePacketsAlarm().cancel()
	if len(conn.undecryptablePackets) == 0 || conn.encryptionLevel == initial {
		return nil
	}

	for i := 0; conn.err == nil && i < len(conn.undecryptablePackets); {
		// A queued ACK can change while the next packet is parsed.
		if err := conn.packetCreator.packet.flushCurrentPacket(conn, now); err != nil {
			return err
		}
		if conn.err != nil {
			return conn.err
		}
		packet := &conn.undecryptablePackets[i]
		conn.lastReceivedPacketInfo = packet.packetInfo
		conn.lastReceivedPacketInfo.now = now
		processed, err := conn.framer.processPacket(packet.packet)
		if err != nil {
			return err
		}
		if processed {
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
	return nil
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

func (conn *quicConnection) maybeProcessCoalescedPackets(now time.Time) (bool, error) {
	processed := false
	for conn.err == nil && !conn.receivedCoalescedPackets.Empty() {
		// A queued ACK can change while the next packet is parsed.
		if err := conn.packetCreator.packet.flushCurrentPacket(conn, now); err != nil {
			return processed, err
		}
		if conn.err != nil {
			return processed, conn.err
		}
		packet := *conn.receivedCoalescedPackets.Front()
		conn.receivedCoalescedPackets.PopFront()
		ok, err := conn.framer.processPacket(packet)
		if err != nil {
			return processed, err
		}
		if ok {
			processed = true
			conn.stats.numCoalescedPacketsProcessed++
		}
	}
	if processed {
		if err := conn.maybeProcessUndecryptablePackets(now); err != nil {
			return processed, err
		}
		if err := conn.maybeSendInResponseToPacket(now); err != nil {
			return processed, err
		}
	}
	return processed, nil
}

func (conn *quicConnection) postProcessAfterAckFrame(ackedNewPacket bool) error {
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
			return newConnectionCloseFrame(qProtocolViolation, 0, "Opportunistic ACK received", conn.framer.currentFrameType)
		}
	}
	conn.setRetransmissionAlarm(info.now)
	if ackedNewPacket {
		conn.onForwardProgressMade(info.now)
	} else if !conn.sentPacketManager.unackedPackets.hasInFlightPackets() && conn.blackholeDetector.isDetectionInProgress() {
		conn.blackholeDetector.stopDetection(false)
	}
	return nil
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
