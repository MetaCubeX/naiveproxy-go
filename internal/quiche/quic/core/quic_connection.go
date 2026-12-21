// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection.{h,cc} in NaiveProxy v154.0.8037.49-5.

// Package core implements QUIC v1 client connections, recovery and stream
// transport.
package core

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

// The connection owns packet parsing, keys, recovery and alarms. It
// dispatches stream and handshake events to its QuicSession visitor.
type quicConnection struct {
	alarmFactory                      quicChromiumAlarmFactory
	alarms                            alarmMultiplexer
	framer                            *quicFramer
	writer                            *chromiumPacketWriter
	selfAddress                       netip.AddrPort
	peerResetToken                    []byte
	lowestPacketSentInCurrentKeyPhase uint64
	largestSeenPacketsWithAck         [spaceCount]uint64
	undecryptablePackets              []undecryptablePacket
	receivedCoalescedPackets          common.QuicheCircularDeque[[]byte]
	maxUndecryptablePackets           int
	stats                             quicConnectionStats
	uberReceivedPacketManager         uberReceivedPacketManager

	visitor                         *Session
	packetCreator                   packetCreator
	lastReceivedPacketInfo          receivedPacketInfo
	sentPacketManager               *sentPacketManager
	serverSupportedVersions         []parsedQuicVersion
	longTermMTU                     uint64
	peerMaxPacketSize               uint64
	largestReceivedPacketSize       uint64
	consecutiveNonRetransmittable   int
	peerIssuedCIDManager            peerIssuedConnectionIDManager
	originalDestinationConnectionID *connectionID
	retrySourceConnectionID         *connectionID
	bufferedPackets                 common.QuicheCircularDeque[[]byte]
	coalescedPacket                 coalescedPacket
	blackholeDetector               networkBlackholeDetector
	idleNetworkDetector             idleNetworkDetector
	pingManager                     pingManager
	receivedServerPreferredAddress  netip.AddrPort

	previousValidatedMTU                uint16
	silentIdleTimeout                   bool
	encryptionLevel                     encryptionLevel
	hasPathChallengeInCurrentPacket     bool
	serverConnectionIDReplacedByInitial bool
	versionNegotiated                   bool
	supportKeyUpdateForConnection       bool
	shouldLastPacketInstigateAcks       bool
	pendingRetransmissionAlarm          bool
	err                                 error
	silent                              bool
	sendingConnectionClose              bool
	writeErrorOccurred                  bool
	isPathDegrading                     bool
	processingAckFrame                  bool
	coalescingDone                      bool
	fillCoalescedPacket                 bool
	handshakePacketSent                 bool
	inProbeTimeOut                      bool
	activeMigrationDisabled             bool

	// Writes resumed by the Go datagram loop.
	probePending bool
	flusher      packetFlusher
}

func (conn *quicConnection) initialize(random *quicheRandom, server connectionID, now time.Time) error {
	conn.framer = newQuicFramer()
	conn.lowestPacketSentInCurrentKeyPhase = noPacketNumber
	conn.stats.firstDecryptedPacket = noPacketNumber
	conn.uberReceivedPacketManager = newUberReceivedPacketManager(&conn.stats)
	conn.packetCreator = newPacketCreator(random, conn.framer, server)
	conn.lastReceivedPacketInfo = receivedPacketInfo{receiptTime: now, now: now, packetNumber: noPacketNumber}
	conn.sentPacketManager = newSentPacketManager(&conn.stats)
	conn.peerMaxPacketSize = defaultMaxPacketSizeTransportParam
	conn.blackholeDetector.delegate = conn
	conn.blackholeDetector.alarm = alarmProxy{&conn.alarms, networkBlackholeDetectorSlot}
	conn.idleNetworkDetector = newIdleNetworkDetector(conn, now)
	conn.pingManager.delegate = conn
	conn.pingManager.alarm = alarmProxy{&conn.alarms, pingSlot}
	conn.pingManager.keepAliveTimeout = pingTimeout

	conn.framer.visitor = conn
	conn.stats.start = now
	conn.sentPacketManager.networkChangeVisitor = conn
	conn.setMaxPacketLength(defaultMaxPacketSize)
	conn.uberReceivedPacketManager.setMaxAckRanges(maxAckRanges)
	conn.uberReceivedPacketManager.enableMultiplePacketNumberSpacesSupport()
	for space := range conn.largestSeenPacketsWithAck {
		conn.largestSeenPacketsWithAck[space] = noPacketNumber
	}
	return conn.installInitialCrypters(server)
}

func (conn *quicConnection) onWriteError(err error) {
	if conn.writeErrorOccurred {
		return
	}
	conn.writeErrorOccurred = true
	errorCode := base.MapSystemError(err)
	// QuicChromiumPacketWriter returns negative net errors. In the
	// upstream Linux ARM64 musl build strerror maps all of them to its
	// entry zero. The phrase is sent on the wire for ERR_MSG_TOO_BIG.
	errorDetails := fmt.Sprintf("Write failed with error: %d (No error information)", errorCode)
	frame := newConnectionCloseFrame(qPacketWriteError, 0, errorDetails, 0)
	frame.cause = err
	writerErrorCode := conn.writer.messageTooBigErrorCode()
	if errorCode == writerErrorCode {
		conn.visitor.fail(frame, false)
		return
	}
	conn.visitor.fail(frame, true)
}

func (conn *quicConnection) onPathMTUIncreased(packetSize uint16) {
	if int(packetSize) > conn.maxPacketLength() {
		conn.previousValidatedMTU = uint16(conn.maxPacketLength())
		conn.setMaxPacketLength(uint64(packetSize))
		// The proxy enables neither MTUH nor MTUL. OnMaxPacketLengthUpdated
		// returns immediately on a disabled MTU discoverer.
	}
}

func (conn *quicConnection) maxPacketLength() int { return int(conn.packetCreator.maxPacketLength) }

func (conn *quicConnection) setMaxPacketLength(length uint64) {
	conn.longTermMTU = length
	conn.stats.maxEgressMTU = maxBytes(conn.stats.maxEgressMTU, conn.longTermMTU)
	conn.packetCreator.setMaxPacketLength(conn.getLimitedMaxPacketSize(length))
}

func (conn *quicConnection) getLimitedMaxPacketSize(suggestedMaxPacketSize uint64) uint64 {
	writerLimit := conn.writer.getMaxPacketSize()
	maxPacketSize := suggestedMaxPacketSize
	if maxPacketSize > writerLimit {
		maxPacketSize = writerLimit
	}
	if maxPacketSize > conn.peerMaxPacketSize {
		maxPacketSize = conn.peerMaxPacketSize
	}
	if maxPacketSize > maxOutgoingPacketSize {
		maxPacketSize = maxOutgoingPacketSize
	}
	return maxPacketSize
}

func (conn *quicConnection) sendAlarm() alarmProxy {
	return alarmProxy{&conn.alarms, sendSlot}
}

func (conn *quicConnection) ackAlarm() alarmProxy {
	return alarmProxy{&conn.alarms, ackSlot}
}

func (conn *quicConnection) retransmissionAlarm() alarmProxy {
	return alarmProxy{&conn.alarms, retransmissionSlot}
}

func (conn *quicConnection) processUndecryptablePacketsAlarm() alarmProxy {
	return alarmProxy{&conn.alarms, processUndecryptablePacketsSlot}
}

func (conn *quicConnection) discardPreviousOneRTTKeysAlarm() alarmProxy {
	return alarmProxy{&conn.alarms, discardPreviousOneRTTKeysSlot}
}

func (conn *quicConnection) cancelAllAlarms() {
	conn.alarms.cancelAllAlarms()
	// The ACK alarm is derived from the deadlines of the three spaces.
	for i := range conn.uberReceivedPacketManager.receivedPacketManagers {
		conn.uberReceivedPacketManager.receivedPacketManagers[i].ackTimeout = time.Time{}
	}
	conn.pingManager.stop()
	conn.blackholeDetector.stopDetection(true)
	conn.idleNetworkDetector.stopDetection()
}

// closeConnection runs after the packet visitor unwinds. A peer close,
// a silent close or host cancellation only tears down local state.
func (conn *quicConnection) closeConnection(dst []byte, now time.Time) [][]byte {
	var datagrams [][]byte
	if frame, ok := conn.err.(*ConnectionError); ok && !frame.Remote && !conn.silent {
		if !conn.writer.isWriteBlocked() {
			datagrams = conn.sendConnectionClosePacket(frame, dst, now)
		} else if conn.packetCreator.hasPendingFrames() && !conn.writer.retryTimer.IsRunning() {
			// A previous UDP submission still owns dst. Preserve the packet
			// already under construction without waiting for a socket retry.
			datagrams = conn.sendConnectionClosePacket(frame, nil, now)
		}
	}
	conn.tearDownLocalConnectionState()
	return datagrams
}

func (conn *quicConnection) tearDownLocalConnectionState() {
	conn.visitor.onChromiumConnectionClosed()
	conn.cancelAllAlarms()
	conn.peerIssuedCIDManager.retireConnectionIDAlarm.cancel()
	conn.peerIssuedCIDManager = peerIssuedConnectionIDManager{}

	// Stream handles may outlive the socket. Drop borrowed packet storage
	// and references retained by the Go connection.
	conn.writer = nil
	conn.undecryptablePackets = nil
	conn.bufferedPackets = common.QuicheCircularDeque[[]byte]{}
	conn.receivedCoalescedPackets = common.QuicheCircularDeque[[]byte]{}
	conn.serverSupportedVersions = nil
	conn.sentPacketManager.unackedPackets = unackedPacketMap{}
	conn.sentPacketManager.lastAckFrame = ackFrame{}
	conn.sentPacketManager.packetsAcked, conn.sentPacketManager.packetsLost = nil, nil
	conn.uberReceivedPacketManager = uberReceivedPacketManager{}
	*conn.framer = quicFramer{}
	conn.packetCreator.retryToken, conn.peerResetToken = nil, nil
	// A pending scope may still be released by the application after close.
	conn.flusher = packetFlusher{depth: conn.flusher.depth}
}

func (conn *quicConnection) installInitialCrypters(connectionID connectionID) error {
	encrypter, decrypter, err := createInitialObfuscators(connectionID)
	if err != nil {
		return err
	}
	conn.setEncrypter(initial, encrypter)
	conn.installDecrypter(initial, decrypter)
	return nil
}

func (conn *quicConnection) neuterUnencryptedPackets(now time.Time) {
	conn.sentPacketManager.neuterUnencryptedPackets()
	conn.setRetransmissionAlarm(now)
	conn.onForwardProgressMade(now)
	conn.uberReceivedPacketManager.resetAckStates(initial)
	conn.ackAlarm().update(conn.uberReceivedPacketManager.getEarliestAckTimeout(), alarmGranularity)
}

func (conn *quicConnection) onHandshakeComplete(now time.Time) {
	conn.sentPacketManager.setHandshakeConfirmed()
	conn.setRetransmissionAlarm(now)
	conn.onForwardProgressMade(now)
	conn.uberReceivedPacketManager.resetAckStates(handshake)
	conn.ackAlarm().update(conn.uberReceivedPacketManager.getEarliestAckTimeout(), alarmGranularity)
	if conn.receivedServerPreferredAddress.IsValid() {
		conn.visitor.onServerPreferredAddressAvailable(conn.receivedServerPreferredAddress)
	}
}

func (conn *quicConnection) isHandshakeComplete() bool {
	return conn.visitor.getHandshakeState() >= handshakeComplete
}

func (conn *quicConnection) isHandshakeConfirmed() bool {
	return conn.visitor.getHandshakeState() == handshakeConfirmed
}

func (conn *quicConnection) getStats() *quicConnectionStats {
	rttStats := &conn.sentPacketManager.rttStats
	minRTT := rttStats.minRTT
	if minRTT == 0 {
		minRTT = rttStats.initialRTT
	}
	conn.stats.minRTTUS = minRTT.Microseconds()
	srtt := rttStats.smoothedOrInitialRTT()
	conn.stats.srttUS = srtt.Microseconds()
	conn.stats.estimatedBandwidth = conn.sentPacketManager.bandwidthEstimate()
	// TcpCubicSenderBytes::PopulateConnectionStats is empty.
	conn.stats.egressMTU = conn.longTermMTU
	conn.stats.ingressMTU = conn.largestReceivedPacketSize
	return &conn.stats
}

func (conn *quicConnection) onKeyUpdate() {
	conn.lowestPacketSentInCurrentKeyPhase = noPacketNumber
	conn.stats.keyUpdateCount++
	conn.discardPreviousOneRTTKeysAlarm().cancel()
}

func (conn *quicConnection) onDecryptedFirstPacketInKeyPhase() {
	conn.discardPreviousOneRTTKeysAlarm().set(conn.lastReceivedPacketInfo.now.Add(3 * conn.sentPacketManager.ptoDelay()))
}

func (conn *quicConnection) maybeHandleAEADConfidentialityLimits(packet *serializedPacket) error {
	if packet.encryptionLevel != application {
		return nil
	}
	packetNumber := packet.packetNumber
	if conn.lowestPacketSentInCurrentKeyPhase == noPacketNumber {
		return nil
	}
	if packetNumber < conn.lowestPacketSentInCurrentKeyPhase {
		errorDetails := fmt.Sprintf("packet_number(%d) < lowest_packet_sent_in_current_key_phase_ (%d)",
			packetNumber, conn.lowestPacketSentInCurrentKeyPhase)
		return newConnectionCloseFrame(qInternalError, 0, errorDetails, 0)
	}
	numPacketsEncryptedInCurrentKeyPhase := packetNumber - conn.lowestPacketSentInCurrentKeyPhase + 1
	confidentialityLimit := conn.framer.getOneRTTEncrypterConfidentialityLimit()
	const keyUpdateConfidentialityLimitOffset = 1000
	var keyUpdateLimit uint64
	if confidentialityLimit > keyUpdateConfidentialityLimitOffset {
		keyUpdateLimit = confidentialityLimit - keyUpdateConfidentialityLimitOffset
	}
	if numPacketsEncryptedInCurrentKeyPhase >= confidentialityLimit {
		allowed := 0
		if conn.isKeyUpdateAllowed() {
			allowed = 1
		}
		errorDetails := fmt.Sprintf(
			"encrypter confidentiality limit reached: "+
				"num_packets_encrypted_in_current_key_phase=%d key_update_limit=%d "+
				"confidentiality_limit=%d IsKeyUpdateAllowed()=%d",
			numPacketsEncryptedInCurrentKeyPhase, keyUpdateLimit, confidentialityLimit, allowed)
		return newConnectionCloseFrame(qAEADLimitReached, 0, errorDetails, 0)
	}
	if conn.isKeyUpdateAllowed() && numPacketsEncryptedInCurrentKeyPhase >= keyUpdateLimit {
		conn.initiateKeyUpdate()
	}
	return nil
}

func (conn *quicConnection) setEncrypter(level encryptionLevel, encrypter *packetCrypter) {
	conn.packetCreator.setEncrypter(level, encrypter)
}

func (conn *quicConnection) removeEncrypter(level encryptionLevel) {
	conn.framer.removeEncrypter(level)
}

func (conn *quicConnection) setDefaultEncryptionLevel(level encryptionLevel) {
	changingLevel := level != conn.encryptionLevel
	if changingLevel && conn.packetCreator.flusherAttached && conn.packetCreator.packet.creator != nil {
		if err := conn.packetCreator.packet.flushCurrentPacket(conn, conn.packetCreator.packet.now); err != nil {
			conn.visitor.fail(err, false)
			return
		}
	}
	conn.encryptionLevel = level
	if !changingLevel {
		return
	}
	conn.packetCreator.updatePacketNumberLength(
		conn.sentPacketManager.leastPacketAwaitedByPeer(level),
		conn.sentPacketManager.estimateMaxPacketsInFlight(conn.maxPacketLength()))
}

func (conn *quicConnection) installDecrypter(level encryptionLevel, decrypter *packetCrypter) {
	conn.framer.installDecrypter(level, decrypter)
	if len(conn.undecryptablePackets) != 0 && !conn.processUndecryptablePacketsAlarm().isSet() {
		conn.processUndecryptablePacketsAlarm().set(time.Now())
	}
}

func (conn *quicConnection) setSourceAddressTokenToSend(token []byte) {
	if !conn.packetCreator.hasRetryToken() {
		conn.packetCreator.setRetryToken(token)
	}
}

func (conn *quicConnection) removeDecrypter(level encryptionLevel) {
	conn.framer.removeDecrypter(level)
}

func (conn *quicConnection) onDiscardPreviousOneRTTKeysAlarm() {
	conn.framer.discardPreviousOneRTTKeys()
}

func (conn *quicConnection) getLargestAckedPacket() uint64 {
	return conn.sentPacketManager.getLargestAckedPacket(conn.lastReceivedPacketInfo.decryptedLevel)
}

func (conn *quicConnection) isKeyUpdateAllowed() bool {
	return conn.supportKeyUpdateForConnection && conn.getLargestAckedPacket() != noPacketNumber &&
		conn.lowestPacketSentInCurrentKeyPhase != noPacketNumber &&
		conn.getLargestAckedPacket() >= conn.lowestPacketSentInCurrentKeyPhase
}

func (conn *quicConnection) initiateKeyUpdate() bool {
	if !conn.isKeyUpdateAllowed() {
		return false
	}
	return conn.framer.doKeyUpdate()
}

func (conn *quicConnection) advanceKeysAndCreateCurrentOneRTTDecrypter() *packetCrypter {
	return conn.visitor.cryptoStream.advanceKeysAndCreateCurrentOneRTTDecrypter()
}

func (conn *quicConnection) createCurrentOneRTTEncrypter() *packetCrypter {
	return conn.visitor.cryptoStream.createCurrentOneRTTEncrypter()
}

func (conn *quicConnection) onPeerIssuedConnectionIDRetired() {
	m := &conn.peerIssuedCIDManager
	// Replace the default path's ID before the alternative path's ID.
	cid := conn.packetCreator.serverConnectionID
	if !cid.isEmpty() && !m.isConnectionIDActive(cid) {
		cid = ""
	}
	if cid.isEmpty() {
		if next := m.consumeOneUnusedConnectionID(); next != nil {
			// Copy the token to the path. The next retirement may erase or
			// overwrite its entry in the manager before the alarm fires.
			conn.peerResetToken = append([]byte(nil), next.statelessResetToken[:]...)
			conn.packetCreator.setServerConnectionID(next.connectionID)
		}
	}
	if migration := conn.visitor.migration; migration != nil {
		migration.replaceRetiredConnectionID(m)
	}
	for _, sequenceNumber := range m.consumeToBeRetiredConnectionIDSequenceNumbers() {
		conn.stats.numRetireConnectionIDSent++
		conn.visitor.sendRetireConnectionID(sequenceNumber)
	}
}

func (conn *quicConnection) retirePeerIssuedConnectionIDsNoLongerOnPath() {
	if conn.peerIssuedCIDManager.activeConnectionIDLimit == 0 {
		return
	}
	var alternative connectionID
	if migration := conn.visitor.migration; migration != nil {
		alternative = migration.alternative.connectionID
	}
	conn.peerIssuedCIDManager.maybeRetireUnusedConnectionIDs([]connectionID{conn.packetCreator.serverConnectionID, alternative})
}

func (conn *quicConnection) createConnectionIDManager() {
	if !conn.packetCreator.serverConnectionID.isEmpty() {
		conn.peerIssuedCIDManager.initialize(conn.packetCreator.serverConnectionID, minNumOfActiveConnectionIDs,
			conn.alarmFactory, conn.visitor.onRetireConnectionIDAlarm)
	}
}
