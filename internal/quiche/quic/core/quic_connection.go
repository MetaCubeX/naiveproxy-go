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

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

// Default value of quic_max_tracked_packet_count.
const maxTrackedPackets = 10000

// The connection owns packet parsing, keys, recovery and alarms. It
// dispatches stream and handshake events to its QuicSession visitor.
type quicConnection struct {
	framer                            *quicFramer
	alarmFactory                      quicChromiumAlarmFactory
	writer                            *chromiumPacketWriter
	clock                             quicClock
	defaultPath                       pathState
	lowestPacketSentInCurrentKeyPhase uint64
	largestSeenPacketsWithAck         [spaceCount]uint64
	undecryptablePackets              []undecryptablePacket
	receivedCoalescedPackets          common.QuicheCircularDeque[[]byte]
	maxUndecryptablePackets           int
	stats                             quicConnectionStats
	uberReceivedPacketManager         uberReceivedPacketManager

	alarms                          alarmMultiplexer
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
	alternativePath                 pathState
	pingManager                     pingManager
	receivedServerPreferredAddress  netip.AddrPort

	previousValidatedMTU                uint16
	idleTimeoutConnectionCloseBehavior  connectionCloseBehavior
	encryptionLevel                     encryptionLevel
	hasPathChallengeInCurrentPacket     bool
	serverConnectionIDReplacedByInitial bool
	versionNegotiated                   bool
	supportKeyUpdateForConnection       bool
	shouldLastPacketInstigateAcks       bool
	pendingRetransmissionAlarm          bool
	err                                 error
	inCloseConnection                   bool
	writeErrorOccurred                  bool
	isPathDegrading                     bool
	processingAckFrame                  bool
	fillCoalescedPacket                 bool
	coalescingDone                      bool
	handshakePacketSent                 bool
	inProbeTimeOut                      bool
	activeMigrationDisabled             bool
}

// The old socket worker owns all datagrams serialized before migration.
// A PATH_RESPONSE may change the writer inside an open packet scope.
func (conn *quicConnection) setQuicPacketWriter(writer *chromiumPacketWriter) {
	conn.flushPackets(false)
	conn.writer.delegate = nil
	conn.writer.retryTimer.Stop()
	conn.writer = writer
}

func (conn *quicConnection) connected() bool { return conn.err == nil }

func (conn *quicConnection) sendPing() {
	conn.sendPingAtLevel(conn.framer.getEncryptionLevelToSendApplicationData())
}

func (conn *quicConnection) ackAlarm() alarmProxy {
	return alarmProxy{&conn.alarms, ackSlot}
}

func (conn *quicConnection) retransmissionAlarm() alarmProxy {
	return alarmProxy{&conn.alarms, retransmissionSlot}
}

func (conn *quicConnection) sendAlarm() alarmProxy {
	return alarmProxy{&conn.alarms, sendSlot}
}

func (conn *quicConnection) processUndecryptablePacketsAlarm() alarmProxy {
	return alarmProxy{&conn.alarms, processUndecryptablePacketsSlot}
}

func (conn *quicConnection) discardPreviousOneRTTKeysAlarm() alarmProxy {
	return alarmProxy{&conn.alarms, discardPreviousOneRTTKeysSlot}
}

// NewConnection constructs the embedded QuicConnection at its final
// address. The pool constructs the Chromium session in the same allocation
// after applying the connection settings.
func NewConnection(socket net.Conn, id connectionID, random *QuicheRandom, runner *chromium.SingleThreadTaskRunner) (*Session, error) {
	s := &Session{
		SocketAddresses: &SocketAddresses{local: socket.LocalAddr(), remote: socket.RemoteAddr()},
		taskRunner:      runner,
		done:            make(chan struct{}),
	}
	factory := quicChromiumAlarmFactory{taskRunner: runner}
	if err := s.quicConnection.initialize(random, id, factory, newChromiumPacketWriter(runner), chromiumClock); err != nil {
		return nil, err
	}
	return s, nil
}

func (conn *quicConnection) initialize(random *QuicheRandom, server connectionID, factory quicChromiumAlarmFactory, writer *chromiumPacketWriter, clock quicClock) error {
	conn.clock = clock
	conn.framer = newQuicFramer()
	conn.alarmFactory = factory
	conn.writer = writer
	conn.defaultPath = pathState{serverConnectionID: server}
	conn.lowestPacketSentInCurrentKeyPhase = noPacketNumber
	conn.stats.firstDecryptedPacket = noPacketNumber
	conn.uberReceivedPacketManager = newUberReceivedPacketManager(&conn.stats)
	conn.alarms.initialize(conn, factory)
	conn.packetCreator = newPacketCreator(server, conn.framer, random, conn)
	conn.lastReceivedPacketInfo = receivedPacketInfo{receiptTime: clock.approximateNow(), packetNumber: noPacketNumber}
	conn.sentPacketManager = newSentPacketManager(clock, &conn.stats)
	conn.peerMaxPacketSize = defaultMaxPacketSizeTransportParam
	conn.blackholeDetector.delegate = conn
	conn.blackholeDetector.alarm = alarmProxy{&conn.alarms, networkBlackholeDetectorSlot}
	conn.idleNetworkDetector = newIdleNetworkDetector(conn, clock.approximateNow())
	conn.pathValidator.initialize(conn)
	conn.pingManager.delegate = conn
	conn.pingManager.alarm = alarmProxy{&conn.alarms, pingSlot}
	conn.pingManager.keepAliveTimeout = PingTimeout
	conn.idleTimeoutConnectionCloseBehavior = sendConnectionClosePacket

	conn.framer.visitor = conn
	conn.stats.start = clock.approximateNow()
	conn.sentPacketManager.networkChangeVisitor = conn
	conn.SetMaxPacketLength(DefaultMaxPacketSize)
	conn.uberReceivedPacketManager.setMaxAckRanges(maxAckRanges)
	conn.uberReceivedPacketManager.enableMultiplePacketNumberSpacesSupport()
	for space := range conn.largestSeenPacketsWithAck {
		conn.largestSeenPacketsWithAck[space] = noPacketNumber
	}
	return conn.installInitialCrypters(conn.defaultPath.serverConnectionID)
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

// The socket worker takes the writer and any termination packets before
// destruction. Keep only the final query results and a cancelled alarm
// state for a ScopedPacketFlusher that outlives the connection.
func (conn *quicConnection) destroy() {
	conn.clearQueuedPackets()
	*conn = quicConnection{
		clock:         conn.clock,
		err:           conn.err,
		stats:         *conn.GetStats(),
		alarms:        alarmMultiplexer{permanentlyCancelled: true},
		packetCreator: packetCreator{maxPacketLength: conn.packetCreator.maxPacketLength},
	}
}

func (conn *quicConnection) onKeyUpdate() {
	conn.lowestPacketSentInCurrentKeyPhase = noPacketNumber
	conn.stats.keyUpdateCount++
	conn.discardPreviousOneRTTKeysAlarm().cancel()
}

func (conn *quicConnection) onDecryptedFirstPacketInKeyPhase() {
	conn.discardPreviousOneRTTKeysAlarm().set(conn.clock.approximateNow().Add(3 * conn.sentPacketManager.ptoDelay()))
}

func (conn *quicConnection) advanceKeysAndCreateCurrentOneRTTDecrypter() *quicCrypter {
	return conn.visitor.advanceKeysAndCreateCurrentOneRTTDecrypter()
}

func (conn *quicConnection) createCurrentOneRTTEncrypter() *quicCrypter {
	return conn.visitor.createCurrentOneRTTEncrypter()
}

func (conn *quicConnection) GetStats() *quicConnectionStats {
	if conn.sentPacketManager == nil {
		return &conn.stats
	}
	rttStats := &conn.sentPacketManager.rttStats
	minRTT := rttStats.minRTT
	if minRTT == 0 {
		minRTT = rttStats.initialRTT
	}
	conn.stats.minRTTUS = minRTT.Microseconds()
	srtt := rttStats.smoothedOrInitialRTT()
	conn.stats.SRTTUS = srtt.Microseconds()
	conn.stats.EstimatedBandwidth = conn.sentPacketManager.bandwidthEstimate()
	// TcpCubicSenderBytes::PopulateConnectionStats is empty.
	conn.stats.egressMTU = conn.longTermMTU
	conn.stats.ingressMTU = conn.largestReceivedPacketSize
	return &conn.stats
}

func (conn *quicConnection) neuterUnencryptedPackets() {
	conn.sentPacketManager.neuterUnencryptedPackets()
	conn.setRetransmissionAlarm()
	conn.onForwardProgressMade()
	conn.uberReceivedPacketManager.resetAckStates(initial)
	conn.ackAlarm().update(conn.uberReceivedPacketManager.getEarliestAckTimeout(), alarmGranularity)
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

func (conn *quicConnection) onUnrecoverableError(code QuicErrorCode, details string) {
	conn.closeConnection(code, details, silentClose)
}

func (conn *quicConnection) onPathMTUIncreased(packetSize uint16) {
	if int(packetSize) > conn.MaxPacketLength() {
		conn.previousValidatedMTU = uint16(conn.MaxPacketLength())
		conn.SetMaxPacketLength(uint64(packetSize))
		// The proxy enables neither MTUH nor MTUL. OnMaxPacketLengthUpdated
		// returns immediately on a disabled MTU discoverer.
	}
}

func (conn *quicConnection) onHandshakeComplete() {
	conn.sentPacketManager.setHandshakeConfirmed()
	conn.setRetransmissionAlarm()
	conn.onForwardProgressMade()
	conn.uberReceivedPacketManager.resetAckStates(handshake)
	conn.ackAlarm().update(conn.uberReceivedPacketManager.getEarliestAckTimeout(), alarmGranularity)
	if conn.receivedServerPreferredAddress.IsValid() {
		conn.visitor.onServerPreferredAddressAvailable(conn.receivedServerPreferredAddress)
	}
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
		flusher := conn.scopedPacketFlusher()
		conn.packetCreator.flushCurrentPacket()
		flusher.flush()
	}
	conn.encryptionLevel = level
	conn.packetCreator.packet.encryptionLevel = level
	if !changingLevel {
		return
	}
	conn.packetCreator.updatePacketNumberLength(
		conn.sentPacketManager.leastPacketAwaitedByPeer(level),
		conn.sentPacketManager.estimateMaxPacketsInFlight(conn.MaxPacketLength()))
}

func (conn *quicConnection) installDecrypter(level encryptionLevel, decrypter *quicCrypter) {
	conn.framer.installDecrypter(level, decrypter)
	if len(conn.undecryptablePackets) != 0 && !conn.processUndecryptablePacketsAlarm().isSet() {
		conn.processUndecryptablePacketsAlarm().set(conn.clock.approximateNow())
	}
}

func (conn *quicConnection) removeDecrypter(level encryptionLevel) {
	conn.framer.removeDecrypter(level)
}

func (conn *quicConnection) onDiscardPreviousOneRTTKeysAlarm() {
	conn.framer.discardPreviousOneRTTKeys()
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

func (conn *quicConnection) closeConnection(code QuicErrorCode, details string, behavior connectionCloseBehavior) {
	if !conn.connected() {
		return
	}
	// Capture the triggering frame before ProcessIetfFrameData unwinds.
	conn.closeWithError(newConnectionCloseFrame(code, 0, details, conn.framer.currentFrameType), behavior)
}

// CloseConnection must finish serializing the close before notifying
// streams. A nested failure while producing that packet cannot replace it.
func (conn *quicConnection) closeWithError(err error, behavior connectionCloseBehavior) {
	if err == nil || !conn.connected() {
		return
	}
	if conn.inCloseConnection {
		return
	}
	conn.inCloseConnection = true
	defer func() { conn.inCloseConnection = false }()
	if frame, ok := err.(*ConnectionError); ok && !frame.Remote {
		// The same logical frame may have several wire encodings. Capture
		// the exact type while visiting it, before the framer advances.
		if !frame.Application && conn.framer != nil && conn.framer.currentFrameType != 0 && frame.FrameType != conn.framer.currentFrameType {
			local := *frame
			local.FrameType = conn.framer.currentFrameType
			frame, err = &local, &local
		}
		if behavior != silentClose && conn.visitor != nil {
			conn.sendConnectionClosePacket(frame)
		}
	}
	conn.tearDownLocalConnectionState(err)
}

func (conn *quicConnection) tearDownLocalConnectionState(err error) {
	if !conn.connected() {
		return
	}
	// Before Session.Initialize there is no socket I/O to finish.
	if conn.visitor == nil {
		conn.err = err
		return
	}
	conn.flushPackets(true)
	conn.err = err
	// Host cancellation has no QUIC close frame. Keep the original
	// error on the connection for the socket and handshake callbacks.
	frame, _ := err.(*ConnectionError)
	if session := conn.visitor.Client; session != nil {
		session.OnConnectionClosed(frame)
	} else {
		conn.visitor.OnConnectionClosed(frame)
	}
	conn.cancelAllAlarms()
	conn.pathValidator.cancelPathValidation()
	conn.peerIssuedCIDManager.retireConnectionIDAlarm.cancel()
	conn.peerIssuedCIDManager = peerIssuedConnectionIDManager{}
}

func (conn *quicConnection) cancelAllAlarms() {
	conn.alarms.cancelAllAlarms()
	conn.ackAlarm().permanentCancel()
	conn.pingManager.stop()
	conn.retransmissionAlarm().permanentCancel()
	conn.sendAlarm().permanentCancel()
	conn.processUndecryptablePacketsAlarm().permanentCancel()
	conn.discardPreviousOneRTTKeysAlarm().permanentCancel()
	conn.blackholeDetector.stopDetection(true)
	conn.idleNetworkDetector.stopDetection()
}

func (conn *quicConnection) MaxPacketLength() int { return int(conn.packetCreator.maxPacketLength) }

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

func (conn *quicConnection) getLargestAckedPacket() uint64 {
	return conn.sentPacketManager.getLargestAckedPacket(conn.lastReceivedPacketInfo.decryptedLevel)
}

func (conn *quicConnection) isHandshakeComplete() bool {
	return conn.visitor.getHandshakeState() >= handshakeComplete
}

func (conn *quicConnection) isHandshakeConfirmed() bool {
	return conn.visitor.getHandshakeState() == handshakeConfirmed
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
		// The probe may outlive its CID when only the default path gets
		// a replacement. Stop accepting resets for the retired CID.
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
			conn.clock, conn.alarmFactory, conn.onPeerIssuedConnectionIDRetired)
	}
}

func (conn *quicConnection) setSourceAddressTokenToSend(token []byte) {
	if !conn.packetCreator.hasRetryToken() {
		conn.packetCreator.setRetryToken(token)
	}
}
