// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection.{h,cc} in NaiveProxy v154.0.8037.49-5.

// Package core implements QUIC v1 client connections, recovery and stream
// transport.
package core

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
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
	defaultPath                       pathState
	alternativePath                   pathState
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
	pathValidator                   pathValidator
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

	flusher packetFlusher
}

// NewConnection constructs the embedded QuicConnection at its final
// address. The pool constructs the Chromium session in the same allocation
// after applying the connection settings. The writer starts with host I/O.
func NewConnection(socket net.Conn, id connectionID, random *quicheRandom, runner *chromium.SingleThreadTaskRunner) (*Session, error) {
	s := &Session{
		SocketAddresses: &SocketAddresses{local: socket.LocalAddr(), remote: socket.RemoteAddr()},
		done:            make(chan struct{}),
	}
	s.alarmFactory = quicChromiumAlarmFactory{taskRunner: runner}
	if err := s.quicConnection.initialize(random, id, time.Now()); err != nil {
		return nil, err
	}
	return s, nil
}

func (conn *quicConnection) initialize(random *quicheRandom, server connectionID, now time.Time) error {
	conn.framer = newQuicFramer()
	conn.defaultPath = pathState{serverConnectionID: server}
	conn.lowestPacketSentInCurrentKeyPhase = noPacketNumber
	conn.stats.firstDecryptedPacket = noPacketNumber
	conn.uberReceivedPacketManager = newUberReceivedPacketManager(&conn.stats)
	conn.packetCreator = newPacketCreator(server, conn.framer, random, conn)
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
	conn.SetMaxPacketLength(DefaultMaxPacketSize)
	conn.uberReceivedPacketManager.setMaxAckRanges(maxAckRanges)
	conn.uberReceivedPacketManager.enableMultiplePacketNumberSpacesSupport()
	for space := range conn.largestSeenPacketsWithAck {
		conn.largestSeenPacketsWithAck[space] = noPacketNumber
	}
	return conn.installInitialCrypters(conn.defaultPath.serverConnectionID)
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
		conn.closeWithError(frame, sendConnectionClosePacket)
		return
	}
	conn.closeWithError(frame, silentClose)
}

func (conn *quicConnection) onPathMTUIncreased(packetSize uint16) {
	if int(packetSize) > conn.maxPacketLength() {
		conn.previousValidatedMTU = uint16(conn.maxPacketLength())
		conn.SetMaxPacketLength(uint64(packetSize))
		// The proxy enables neither MTUH nor MTUL. OnMaxPacketLengthUpdated
		// returns immediately on a disabled MTU discoverer.
	}
}

func (conn *quicConnection) maxPacketLength() int { return int(conn.packetCreator.maxPacketLength) }

// The old socket worker owns all datagrams serialized before migration.
// A PATH_RESPONSE may change the writer inside an open packet scope.
func (conn *quicConnection) setQuicPacketWriter(writer *chromiumPacketWriter) {
	if old := conn.flusher.batchWriter; old != nil {
		old.submitPacket(conn.flusher.packet)
		conn.flusher = packetFlusher{now: conn.flusher.now}
	}
	if conn.writer != nil {
		conn.writer.delegate = nil
		conn.writer.retryTimer.Stop()
	}
	conn.writer = writer
}

func (conn *quicConnection) SetMaxPacketLength(length uint64) {
	conn.longTermMTU = length
	conn.stats.maxEgressMTU = max(conn.stats.maxEgressMTU, conn.longTermMTU)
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

func (conn *quicConnection) onUnrecoverableError(code QuicErrorCode, details string) {
	conn.closeConnection(code, details, silentClose)
}

func (conn *quicConnection) closeConnection(code QuicErrorCode, details string, silent bool) {
	if conn.err != nil {
		return
	}
	// Capture the triggering frame before ProcessIetfFrameData unwinds.
	conn.closeWithError(newConnectionCloseFrame(code, 0, details, conn.framer.currentFrameType), silent)
}

// The first error disconnects the connection immediately. The packet
// visitor may still be using the framer and the writer's scratch buffer.
// Finish the close on the same sequence once the visitor returns.
func (conn *quicConnection) closeWithError(err error, silent bool) {
	if err == nil || conn.err != nil {
		return
	}
	// The same logical frame may have several wire encodings. Capture
	// the exact type while visiting it, before the framer advances.
	if frame, ok := err.(*ConnectionError); ok && !frame.Remote && !frame.Application &&
		conn.framer != nil && conn.framer.currentFrameType != 0 && frame.FrameType != conn.framer.currentFrameType {
		local := *frame
		local.FrameType = conn.framer.currentFrameType
		err = &local
	}
	conn.err = err
	conn.silent = silent
	if conn.visitor != nil {
		conn.visitor.scheduleClose()
	}
}

func (conn *quicConnection) finishClose(dst []byte, now time.Time) [][]byte {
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
	conn.pathValidator.cancelPathValidation()
	conn.peerIssuedCIDManager.retireConnectionIDAlarm.cancel()
	conn.peerIssuedCIDManager = peerIssuedConnectionIDManager{}
	conn.visitor.releaseTransportState()
}

func (conn *quicConnection) installInitialCrypters(connectionID connectionID) error {
	encrypter, decrypter, err := createInitialObfuscators(IsClient, connectionID)
	if err != nil {
		return err
	}
	conn.setEncrypter(initial, encrypter)
	conn.installDecrypter(initial, decrypter)
	return nil
}

func (conn *quicConnection) neuterUnencryptedPackets(now time.Time) {
	conn.packetCreator.pendingInitialCrypto = interval{}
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

func (conn *quicConnection) maybeHandleAEADConfidentialityLimits(packet *serializedPacket) bool {
	if packet.encryptionLevel != application {
		return false
	}
	packetNumber := packet.packetNumber
	if conn.lowestPacketSentInCurrentKeyPhase == noPacketNumber {
		return false
	}
	if packetNumber < conn.lowestPacketSentInCurrentKeyPhase {
		errorDetails := fmt.Sprintf("packet_number(%d) < lowest_packet_sent_in_current_key_phase_ (%d)",
			packetNumber, conn.lowestPacketSentInCurrentKeyPhase)
		conn.closeConnection(qInternalError, errorDetails, sendConnectionClosePacket)
		return true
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
		conn.closeConnection(qAEADLimitReached, errorDetails, sendConnectionClosePacket)
		return true
	}
	if conn.isKeyUpdateAllowed() && numPacketsEncryptedInCurrentKeyPhase >= keyUpdateLimit {
		conn.initiateKeyUpdate()
	}
	return false
}

func (conn *quicConnection) setEncrypter(level encryptionLevel, encrypter *quicCrypter) {
	conn.packetCreator.setEncrypter(level, encrypter)
}

func (conn *quicConnection) removeEncrypter(level encryptionLevel) {
	conn.framer.removeEncrypter(level)
}

func (conn *quicConnection) setDefaultEncryptionLevel(level encryptionLevel) {
	changingLevel := level != conn.encryptionLevel
	if changingLevel && conn.packetCreator.hasPendingFrames() {
		conn.packetCreator.flushCurrentPacket()
		if conn.err != nil && !conn.sendingConnectionClose {
			return
		}
	}
	conn.encryptionLevel = level
	conn.packetCreator.packet.encryptionLevel = level
	if !changingLevel {
		return
	}
	conn.packetCreator.updatePacketNumberLength(
		conn.sentPacketManager.leastPacketAwaitedByPeer(level),
		conn.sentPacketManager.estimateMaxPacketsInFlight(conn.maxPacketLength()))
}

func (conn *quicConnection) installDecrypter(level encryptionLevel, decrypter *quicCrypter) {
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

func (conn *quicConnection) advanceKeysAndCreateCurrentOneRTTDecrypter() *quicCrypter {
	return conn.visitor.cryptoStream.advanceKeysAndCreateCurrentOneRTTDecrypter()
}

func (conn *quicConnection) createCurrentOneRTTEncrypter() *quicCrypter {
	return conn.visitor.cryptoStream.createCurrentOneRTTEncrypter()
}

func (conn *quicConnection) onPeerIssuedConnectionIDRetired() {
	manager := &conn.peerIssuedCIDManager
	defaultPath, alternativePath := &conn.defaultPath, &conn.alternativePath
	samePeerConnectionID := defaultPath.serverConnectionID == alternativePath.serverConnectionID

	if !defaultPath.serverConnectionID.isEmpty() && !manager.isConnectionIDActive(defaultPath.serverConnectionID) {
		defaultPath.serverConnectionID = ""
	}
	if defaultPath.serverConnectionID.isEmpty() {
		if next := manager.consumeOneUnusedConnectionID(); next != nil {
			defaultPath.serverConnectionID = next.connectionID
			// The manager may overwrite its vector before the next alarm.
			defaultPath.statelessResetToken = bytes.Clone(next.statelessResetToken[:])
			conn.packetCreator.setServerConnectionID(next.connectionID)
		}
	}

	if samePeerConnectionID {
		alternativePath.serverConnectionID = defaultPath.serverConnectionID
		alternativePath.statelessResetToken = defaultPath.statelessResetToken
	} else if !alternativePath.serverConnectionID.isEmpty() && !manager.isConnectionIDActive(alternativePath.serverConnectionID) {
		alternativePath.serverConnectionID = ""
		alternativePath.statelessResetToken = nil
		if next := manager.consumeOneUnusedConnectionID(); next != nil {
			alternativePath.serverConnectionID = next.connectionID
			alternativePath.statelessResetToken = bytes.Clone(next.statelessResetToken[:])
		}
	}

	for _, sequenceNumber := range manager.consumeToBeRetiredConnectionIDSequenceNumbers() {
		conn.stats.numRetireConnectionIDSent++
		conn.visitor.sendRetireConnectionID(sequenceNumber)
	}
}

func (conn *quicConnection) retirePeerIssuedConnectionIDsNoLongerOnPath() {
	if conn.peerIssuedCIDManager.activeConnectionIDLimit == 0 {
		return
	}
	conn.peerIssuedCIDManager.maybeRetireUnusedConnectionIDs([]connectionID{
		conn.defaultPath.serverConnectionID, conn.alternativePath.serverConnectionID,
	})
}

func (conn *quicConnection) createConnectionIDManager() {
	if !conn.defaultPath.serverConnectionID.isEmpty() {
		conn.peerIssuedCIDManager.initialize(conn.defaultPath.serverConnectionID, minNumOfActiveConnectionIDs,
			conn.alarmFactory, conn.visitor.onRetireConnectionIDAlarm)
	}
}
