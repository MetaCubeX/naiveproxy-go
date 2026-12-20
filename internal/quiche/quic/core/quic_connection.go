// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection.cc in NaiveProxy v154.0.8037.49-5.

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
	quicConnectionStats
	received uberReceivedPacketManager

	// The multiplexer borrows the other deadlines from their managers.
	sendAlarm                        time.Time
	ackAlarm                         time.Time
	retransmissionAlarm              time.Time
	processUndecryptablePacketsAlarm time.Time
	discardPreviousOneRTTKeysAlarm   time.Time

	visitor                         *Session
	creator                         packetCreator
	lastReceivedPacketInfo          receivedPacketInfo
	sent                            *sentPacketManager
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
	conn.firstDecryptedPacket = noPacketNumber
	conn.received = newUberReceivedPacketManager(&conn.quicConnectionStats)
	conn.creator = newPacketCreator(random, conn.framer, server)
	conn.lastReceivedPacketInfo = receivedPacketInfo{receiptTime: now, now: now, packetNumber: noPacketNumber}
	conn.sent = newSentPacketManager(&conn.quicConnectionStats)
	conn.peerMaxPacketSize = defaultMaxPacketSizeTransportParam
	conn.blackholeDetector.delegate = conn
	conn.idleNetworkDetector = newIdleNetworkDetector(conn, now)
	conn.pingManager.delegate = conn
	conn.pingManager.keepAliveTimeout = pingTimeout

	conn.framer.visitor = conn
	conn.start = now
	conn.sent.networkChangeVisitor = conn
	conn.setMaxPacketLength(defaultMaxPacketSize)
	conn.received.setMaxAckRanges(maxAckRanges)
	conn.received.enableMultiplePacketNumberSpacesSupport()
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
	code := base.MapSystemError(err)
	// QuicChromiumPacketWriter returns negative net errors. In the
	// upstream Linux ARM64 musl build strerror maps all of them to its
	// entry zero. The phrase is sent on the wire for ERR_MSG_TOO_BIG.
	detail := fmt.Sprintf("Write failed with error: %d (No error information)", code)
	e := newConnectionCloseFrame(qPacketWriteError, 0, detail, 0)
	e.cause = err
	if code == base.ERR_MSG_TOO_BIG {
		conn.visitor.fail(e, false)
		return
	}
	conn.visitor.fail(e, true)
}

func (conn *quicConnection) onPathMTUIncreased(packetSize uint16) {
	if int(packetSize) > conn.maxPacketLength() {
		conn.previousValidatedMTU = uint16(conn.maxPacketLength())
		conn.setMaxPacketLength(uint64(packetSize))
		// The proxy enables neither MTUH nor MTUL. OnMaxPacketLengthUpdated
		// returns immediately on a disabled MTU discoverer.
	}
}

func (conn *quicConnection) maxPacketLength() int { return int(conn.creator.maxPacketLength) }

func (conn *quicConnection) setMaxPacketLength(length uint64) {
	conn.longTermMTU = length
	conn.sent.stats.maxEgressMTU = maxBytes(conn.sent.stats.maxEgressMTU, conn.longTermMTU)
	conn.creator.setMaxPacketLength(conn.getLimitedMaxPacketSize(length))
}

func (conn *quicConnection) getLimitedMaxPacketSize(suggestedMaxPacketSize uint64) uint64 {
	// QuicChromiumPacketWriter::GetMaxPacketSize is fixed on this socket.
	const writerLimit = maxOutgoingPacketSize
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

func (conn *quicConnection) cancelAllAlarms() {
	conn.alarms.cancelAllAlarms()
	// The ACK alarm is derived from the deadlines of the three spaces.
	for i := range conn.received.receivedPacketManagers {
		conn.received.receivedPacketManagers[i].ackTimeout = time.Time{}
	}
	conn.pingManager.stop()
	conn.retransmissionAlarm, conn.sendAlarm, conn.ackAlarm = time.Time{}, time.Time{}, time.Time{}
	conn.processUndecryptablePacketsAlarm = time.Time{}
	conn.discardPreviousOneRTTKeysAlarm = time.Time{}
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
		} else if conn.creator.hasPendingFrames() && !conn.writer.retryTimer.IsRunning() {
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
	conn.sent.unacked = unackedPacketMap{}
	conn.sent.lastAckFrame = ackFrame{}
	conn.sent.acked, conn.sent.lost = nil, nil
	conn.received = uberReceivedPacketManager{}
	*conn.framer = quicFramer{}
	conn.creator.token, conn.peerResetToken = nil, nil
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
	conn.sent.neuterUnencryptedPackets()
	conn.setRetransmissionAlarm(now)
	conn.onForwardProgressMade(now)
	conn.received.resetAckStates(initial)
	updateAlarm(&conn.ackAlarm, conn.received.getEarliestAckTimeout(), alarmGranularity)
}

func (conn *quicConnection) onHandshakeComplete(now time.Time) {
	conn.sent.setHandshakeConfirmed()
	conn.setRetransmissionAlarm(now)
	conn.onForwardProgressMade(now)
	conn.received.resetAckStates(handshake)
	updateAlarm(&conn.ackAlarm, conn.received.getEarliestAckTimeout(), alarmGranularity)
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
	rtt := &conn.sent.rtt
	minimum := rtt.minimum
	if minimum == 0 {
		minimum = rtt.initial
	}
	stats := &conn.quicConnectionStats
	stats.minRTTUS = minimum.Microseconds()
	stats.srttUS = rtt.smoothedOrInitialRTT().Microseconds()
	stats.estimatedBandwidth = conn.sent.pacing.sender.bandwidthEstimate()
	// TcpCubicSenderBytes::PopulateConnectionStats is empty.
	stats.egressMTU = conn.longTermMTU
	stats.ingressMTU = conn.largestReceivedPacketSize
	return stats
}

func (conn *quicConnection) onKeyUpdate() {
	conn.lowestPacketSentInCurrentKeyPhase = noPacketNumber
	conn.sent.stats.keyUpdateCount++
	conn.discardPreviousOneRTTKeysAlarm = time.Time{}
}

func (conn *quicConnection) onDecryptedFirstPacketInKeyPhase() {
	conn.discardPreviousOneRTTKeysAlarm = conn.lastReceivedPacketInfo.now.Add(3 * conn.sent.ptoDelay())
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
		return newConnectionCloseFrame(qInternalError, 0, fmt.Sprintf("packet_number(%d) < lowest_packet_sent_in_current_key_phase_ (%d)", packetNumber, conn.lowestPacketSentInCurrentKeyPhase), 0)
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
		return newConnectionCloseFrame(qAEADLimitReached, 0, fmt.Sprintf("encrypter confidentiality limit reached: num_packets_encrypted_in_current_key_phase=%d key_update_limit=%d confidentiality_limit=%d IsKeyUpdateAllowed()=%d", numPacketsEncryptedInCurrentKeyPhase, keyUpdateLimit, confidentialityLimit, allowed), 0)
	}
	if conn.isKeyUpdateAllowed() && numPacketsEncryptedInCurrentKeyPhase >= keyUpdateLimit {
		conn.initiateKeyUpdate()
	}
	return nil
}

func (conn *quicConnection) setEncrypter(level encryptionLevel, encrypter *packetCrypter) {
	conn.creator.setEncrypter(level, encrypter)
}

func (conn *quicConnection) removeEncrypter(level encryptionLevel) {
	conn.framer.removeEncrypter(level)
}

func (conn *quicConnection) setDefaultEncryptionLevel(level encryptionLevel) {
	changingLevel := level != conn.encryptionLevel
	if changingLevel && conn.creator.flusherAttached && conn.creator.packet.framer != nil {
		if err := conn.creator.packet.flushCurrentPacket(conn, conn.creator.packet.now); err != nil {
			conn.visitor.fail(err, false)
			return
		}
	}
	conn.encryptionLevel = level
	if !changingLevel {
		return
	}
	conn.creator.updatePacketNumberLength(conn.sent.leastPacketAwaitedByPeer(level), conn.sent.estimateMaxPacketsInFlight(conn.maxPacketLength()))
}

func (conn *quicConnection) installDecrypter(level encryptionLevel, decrypter *packetCrypter) {
	conn.framer.installDecrypter(level, decrypter)
	if len(conn.undecryptablePackets) != 0 && conn.processUndecryptablePacketsAlarm.IsZero() {
		conn.processUndecryptablePacketsAlarm = time.Now()
	}
}

func (conn *quicConnection) setSourceAddressTokenToSend(token []byte) {
	if !conn.creator.hasRetryToken() {
		conn.creator.setRetryToken(token)
	}
}

func (conn *quicConnection) removeDecrypter(level encryptionLevel) {
	conn.framer.removeDecrypter(level)
}

func (conn *quicConnection) onDiscardPreviousOneRTTKeysAlarm() {
	conn.framer.discardPreviousOneRTTKeys()
}

func (conn *quicConnection) getLargestAckedPacket() uint64 {
	return conn.sent.getLargestAckedPacket(conn.lastReceivedPacketInfo.decryptedLevel)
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
	cid := conn.creator.serverID
	if !cid.isEmpty() && !m.isConnectionIDActive(cid) {
		cid = ""
	}
	if cid.isEmpty() {
		if next := m.consumeOneUnusedConnectionID(); next != nil {
			// Copy the token to the path. The next retirement may erase or
			// overwrite its entry in the manager before the alarm fires.
			conn.peerResetToken = append([]byte(nil), next.statelessResetToken[:]...)
			conn.creator.setServerConnectionID(next.connectionID)
		}
	}
	if migration := conn.visitor.migration; migration != nil {
		migration.replaceRetiredConnectionID(m)
	}
	for _, sequenceNumber := range m.consumeToBeRetiredConnectionIDSequenceNumbers() {
		conn.sent.stats.numRetireConnectionIDSent++
		conn.visitor.sendRetireConnectionID(sequenceNumber)
	}
}

func (conn *quicConnection) retirePeerIssuedConnectionIDsNoLongerOnPath() {
	if conn.peerIssuedCIDManager.limit == 0 {
		return
	}
	var alternative connectionID
	if migration := conn.visitor.migration; migration != nil {
		alternative = migration.alternative.connectionID
	}
	conn.peerIssuedCIDManager.maybeRetireUnusedConnectionIDs([]connectionID{conn.creator.serverID, alternative})
}

func (conn *quicConnection) createConnectionIDManager() {
	if !conn.creator.serverID.isEmpty() {
		conn.peerIssuedCIDManager.initialize(conn.creator.serverID, minNumOfActiveConnectionIDs, conn.alarmFactory, conn.visitor.onRetireConnectionIDAlarm)
	}
}
