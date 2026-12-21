// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"fmt"
	"strings"
	"time"
)

const numRTOsForBlackholeDetection = 5

// The session owns liveness_testing_in_progress_. The connection only
// decides whether to probe and queues the packet for the socket writer.
func (conn *quicConnection) maybeTestLiveness(now time.Time) bool {
	if conn.encryptionLevel != application {
		return false
	}
	idleNetworkDeadline := conn.idleNetworkDetector.getIdleNetworkDeadline()
	if idleNetworkDeadline.IsZero() {
		return false
	}
	if now.After(idleNetworkDeadline) {
		// Chromium does not send the CIDT option for this proxy.
		return false
	}
	timeout := idleNetworkDeadline.Sub(now)
	if 2*timeout > conn.idleNetworkDetector.idleNetworkTimeout {
		return false
	}
	if !conn.sentPacketManager.isLessThanThreePTOs(timeout) {
		return false
	}
	conn.probePending = true
	conn.visitor.signal()
	return true
}

func (conn *quicConnection) onSendAlarm(now time.Time) error {
	return conn.writeIfNotBlocked(now)
}

func (conn *quicConnection) onIdleDetectorAlarm(now time.Time) error {
	return conn.idleNetworkDetector.onAlarm(now)
}

func (conn *quicConnection) onPingAlarm(now time.Time) error {
	return conn.pingManager.onAlarm(now)
}

func (conn *quicConnection) onNetworkBlackholeDetectorAlarm() error {
	return conn.blackholeDetector.onAlarm()
}

func (conn *quicConnection) onRetransmissionAlarm(now time.Time) error {
	// ScopedRetransmissionTimeoutIndicator covers loss and PTO callbacks,
	// including the path where the socket cannot accept another write.
	conn.inProbeTimeOut = true
	defer func() { conn.inProbeTimeOut = false }()
	if conn.err != nil {
		return nil
	}
	previousCreatedPacketNumber := conn.packetCreator.packetNumber
	retransmissionMode := conn.sentPacketManager.onRetransmissionTimeout(now)
	if retransmissionMode == ptoMode {
		const numPacketNumbersToSkip = 1
		conn.packetCreator.skipNPacketNumbers(numPacketNumbersToSkip,
			conn.sentPacketManager.leastPacketAwaitedByPeer(conn.encryptionLevel),
			conn.sentPacketManager.estimateMaxPacketsInFlight(conn.maxPacketLength()))
		previousCreatedPacketNumber += numPacketNumbersToSkip
	}
	if !conn.sentPacketManager.unackedPackets.hasInFlightPackets() && conn.blackholeDetector.isDetectionInProgress() {
		conn.blackholeDetector.stopDetection(false)
	}
	if err := conn.writeIfNotBlocked(now); err != nil {
		return err
	}
	if conn.err != nil {
		return conn.err
	}

	// New data sent above consumes the pending timer transmission first.
	if conn.writer != nil {
		conn.sentPacketManager.maybeSendProbePacket(now)
		if conn.err != nil {
			return conn.err
		}
		if conn.packetCreator.packetNumber == previousCreatedPacketNumber &&
			retransmissionMode == ptoMode && !conn.visitor.willingAndAbleToWrite() {
			space, earliest := conn.sentPacketManager.getEarliestPacketSentTimeForPTO()
			var err error
			if !earliest.IsZero() {
				err = conn.sendPingAtLevel(conn.getEncryptionLevelToSendPingForSpace(space), now)
			} else if conn.framer.encrypter[handshake] != nil {
				err = conn.sendPingAtLevel(handshake, now)
			} else if conn.framer.encrypter[initial] != nil {
				err = conn.sendPingAtLevel(initial, now)
			}
			if err != nil {
				return err
			}
		}
	}
	if !conn.hasQueuedData() && !conn.retransmissionAlarm().isSet() {
		conn.setRetransmissionAlarm(now)
	}
	return nil
}

func (conn *quicConnection) getPathMTUReductionDeadline(now time.Time) time.Time {
	if conn.previousValidatedMTU == 0 {
		return time.Time{}
	}
	delay := conn.sentPacketManager.getMTUReductionDelay(numRTOsForBlackholeDetection)
	if delay == 0 {
		return time.Time{}
	}
	return now.Add(delay)
}

func (conn *quicConnection) maybeRevertToPreviousMTU() bool {
	if conn.previousValidatedMTU == 0 {
		return false
	}
	conn.setMaxPacketLength(uint64(conn.previousValidatedMTU))
	// This client's MTU discoverer and its alarm are already disabled.
	conn.previousValidatedMTU = 0
	return true
}

func (conn *quicConnection) setNetworkTimeouts(handshakeTimeout, idleTimeout time.Duration) {
	if idleTimeout > time.Second {
		idleTimeout -= time.Second
	}
	conn.idleNetworkDetector.setTimeouts(handshakeTimeout, idleTimeout)
}

func (conn *quicConnection) setKeepAlivePingTimeout(keepAlivePingTimeout time.Duration) {
	conn.pingManager.setKeepAliveTimeout(keepAlivePingTimeout)
}

func (conn *quicConnection) setPingAlarm(now time.Time) {
	if conn.err != nil {
		return
	}
	conn.pingManager.setAlarm(now, conn.visitor.shouldKeepConnectionAlive())
}

func (conn *quicConnection) setRetransmissionAlarm(now time.Time) {
	if conn.err != nil {
		if conn.retransmissionAlarm().isSet() {
			conn.retransmissionAlarm().cancel()
		}
		return
	}
	if conn.packetCreator.flusherAttached {
		conn.pendingRetransmissionAlarm = true
		return
	}
	if !conn.isHandshakeConfirmed() {
		if _, earliestSent := conn.sentPacketManager.getEarliestPacketSentTimeForPTO(); earliestSent.IsZero() {
			if conn.retransmissionAlarm().isSet() && conn.getRetransmissionDeadline(now).After(conn.retransmissionAlarm().deadline()) {
				return
			}
		}
	}
	conn.retransmissionAlarm().update(conn.getRetransmissionDeadline(now), alarmGranularity)
}

func (conn *quicConnection) onForwardProgressMade(now time.Time) {
	if conn.err != nil {
		return
	}
	if conn.isPathDegrading {
		conn.stats.numForwardProgressAfterPathDegrading++
		conn.isPathDegrading = false
	}
	if conn.sentPacketManager.unackedPackets.hasInFlightPackets() {
		conn.blackholeDetector.restartDetection(conn.getPathDegradingDeadline(now), conn.getNetworkBlackholeDeadline(now), conn.getPathMTUReductionDeadline(now))
	} else {
		conn.blackholeDetector.stopDetection(false)
	}
}

func (conn *quicConnection) onPathDegradingDetected() {
	conn.isPathDegrading = true
	conn.visitor.onPathDegrading()
	conn.stats.numPathDegrading++
}

func (conn *quicConnection) onBlackholeDetected() error {
	if !conn.sentPacketManager.unackedPackets.hasInFlightPackets() {
		return nil
	}
	return newConnectionCloseFrame(qTooManyRTOS, 0, "Network blackhole detected", 0)
}

func (conn *quicConnection) onPathMTUReductionDetected() {
	conn.maybeRevertToPreviousMTU()
}

func (conn *quicConnection) onHandshakeTimeout(now time.Time) error {
	duration := now.Sub(conn.stats.start)
	errorDetails := fmt.Sprintf("Handshake timeout expired after %s. Timeout:%s", deltaDebuggingValue(duration), deltaDebuggingValue(conn.idleNetworkDetector.handshakeTimeout))
	errorDetails += " " + conn.undecryptablePacketsInfo()
	return newConnectionCloseFrame(qHandshakeTimeout, 0, errorDetails, 0)
}

func (conn *quicConnection) onIdleNetworkDetected(now time.Time) error {
	duration := now.Sub(conn.idleNetworkDetector.lastNetworkActivityTime())
	errorDetails := fmt.Sprintf("No recent network activity after %s. Timeout:%s", deltaDebuggingValue(duration), deltaDebuggingValue(conn.idleNetworkDetector.idleNetworkTimeout))
	if !conn.isHandshakeComplete() {
		errorDetails += " " + conn.undecryptablePacketsInfo()
	}
	hasConsecutivePTO := conn.sentPacketManager.consecutivePTOCount > 0
	if hasConsecutivePTO || conn.visitor.shouldKeepConnectionAlive() {
		if !hasConsecutivePTO {
			errorDetails += ", " + conn.visitor.getStreamsInfoForLogging(now)
		}
		conn.silent = false
		return newConnectionCloseFrame(qNetworkIdleTimeout, 0, errorDetails, 0)
	}
	conn.silent = conn.silentIdleTimeout
	return newConnectionCloseFrame(qNetworkIdleTimeout, 0, errorDetails, 0)
}

func (conn *quicConnection) onKeepAliveTimeout(now time.Time) error {
	if conn.retransmissionAlarm().isSet() || !conn.visitor.shouldKeepConnectionAlive() {
		return nil
	}
	return conn.sendPingAtLevel(conn.framer.getEncryptionLevelToSendApplicationData(), now)
}

func (conn *quicConnection) getPathDegradingDeadline(now time.Time) time.Time {
	if !conn.shouldDetectPathDegrading() {
		return time.Time{}
	}
	return now.Add(conn.sentPacketManager.getPathDegradingDelay())
}

func (conn *quicConnection) shouldDetectPathDegrading() bool {
	if conn.err != nil {
		return false
	}
	return conn.isHandshakeConfirmed() && !conn.isPathDegrading
}

func (conn *quicConnection) getNetworkBlackholeDeadline(now time.Time) time.Time {
	if !conn.shouldDetectBlackhole() {
		return time.Time{}
	}
	blackholeDelay := conn.sentPacketManager.getNetworkBlackholeDelay(numRTOsForBlackholeDetection)
	if !conn.shouldDetectPathDegrading() {
		return now.Add(blackholeDelay)
	}
	return now.Add(calculateNetworkBlackholeDelay(blackholeDelay,
		conn.sentPacketManager.getPathDegradingDelay(), conn.sentPacketManager.ptoDelay()))
}

func calculateNetworkBlackholeDelay(blackholeDelay, pathDegradingDelay, ptoDelay time.Duration) time.Duration {
	minDelay := pathDegradingDelay + 2*ptoDelay
	return maxDelta(minDelay, blackholeDelay)
}

func (conn *quicConnection) shouldDetectBlackhole() bool {
	if conn.err != nil {
		return false
	}
	if !conn.isHandshakeConfirmed() {
		return false
	}
	// The client uses default_enable_5rto_blackhole_detection.
	return conn.isHandshakeComplete()
}

func (conn *quicConnection) getRetransmissionDeadline(now time.Time) time.Time {
	if !conn.isHandshakeConfirmed() && conn.stats.ptoCount == 0 &&
		conn.framer.decrypter[handshake] == nil && len(conn.undecryptablePackets) != 0 {
		return now.Add(alarmGranularity)
	}
	return conn.sentPacketManager.getRetransmissionTime(now)
}

func (conn *quicConnection) undecryptablePacketsInfo() string {
	var info strings.Builder
	fmt.Fprintf(&info, "num_undecryptable_packets: %d {", len(conn.undecryptablePackets))
	for _, p := range conn.undecryptablePackets {
		fmt.Fprintf(&info, "[%s, %d]", p.encryptionLevel, len(p.packet))
	}
	info.WriteByte('}')
	return info.String()
}
