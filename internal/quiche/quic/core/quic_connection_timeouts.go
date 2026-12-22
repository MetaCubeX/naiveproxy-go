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
// decides when to test the current path.
func (conn *quicConnection) maybeTestLiveness() bool {
	if conn.encryptionLevel != application {
		return false
	}
	idleNetworkDeadline := conn.idleNetworkDetector.getIdleNetworkDeadline()
	if idleNetworkDeadline.IsZero() {
		return false
	}
	now := conn.clock.approximateNow()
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
	conn.sendConnectivityProbingPacket(conn.writer)
	return true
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

func (conn *quicConnection) onSendAlarm() {
	conn.writeIfNotBlocked()
}

func (conn *quicConnection) getPathMTUReductionDeadline() time.Time {
	if conn.previousValidatedMTU == 0 {
		return time.Time{}
	}
	delay := conn.sentPacketManager.getMTUReductionDelay(numRTOsForBlackholeDetection)
	if delay == 0 {
		return time.Time{}
	}
	return conn.clock.approximateNow().Add(delay)
}

func (conn *quicConnection) maybeRevertToPreviousMTU() bool {
	if conn.previousValidatedMTU == 0 {
		return false
	}
	conn.SetMaxPacketLength(uint64(conn.previousValidatedMTU))
	// This client's MTU discoverer and its alarm are already disabled.
	conn.previousValidatedMTU = 0
	return true
}

func (conn *quicConnection) onRetransmissionAlarm() {
	// ScopedRetransmissionTimeoutIndicator covers loss and PTO callbacks,
	// including the path where the socket cannot accept another write.
	conn.inProbeTimeOut = true
	defer func() { conn.inProbeTimeOut = false }()
	if !conn.connected() {
		return
	}
	previousCreatedPacketNumber := conn.packetCreator.packet.packetNumber
	retransmissionMode := conn.sentPacketManager.onRetransmissionTimeout()
	if retransmissionMode == ptoMode {
		const numPacketNumbersToSkip = 1
		conn.packetCreator.skipNPacketNumbers(numPacketNumbersToSkip,
			conn.sentPacketManager.leastPacketAwaitedByPeer(conn.encryptionLevel),
			conn.sentPacketManager.estimateMaxPacketsInFlight(conn.MaxPacketLength()))
		previousCreatedPacketNumber += numPacketNumbersToSkip
	}
	if !conn.sentPacketManager.unackedPackets.hasInFlightPackets() && conn.blackholeDetector.isDetectionInProgress() {
		conn.blackholeDetector.stopDetection(false)
	}
	conn.writeIfNotBlocked()
	if !conn.connected() {
		return
	}

	// New data sent above consumes the pending timer transmission first.
	conn.sentPacketManager.maybeSendProbePacket()
	if !conn.connected() {
		return
	}
	if conn.packetCreator.packet.packetNumber == previousCreatedPacketNumber &&
		retransmissionMode == ptoMode && !conn.visitor.willingAndAbleToWrite() {
		space, earliest := conn.sentPacketManager.getEarliestPacketSentTimeForPTO()
		if !earliest.IsZero() {
			conn.sendPingAtLevel(conn.getEncryptionLevelToSendPingForSpace(space))
		} else if conn.framer.encrypter[handshake] != nil {
			conn.sendPingAtLevel(handshake)
		} else if conn.framer.encrypter[initial] != nil {
			conn.sendPingAtLevel(initial)
		}
	}
	if !conn.hasQueuedData() && !conn.retransmissionAlarm().isSet() {
		conn.setRetransmissionAlarm()
	}
}

func (conn *quicConnection) setNetworkTimeouts(handshakeTimeout, idleTimeout time.Duration) {
	if idleTimeout > time.Second {
		idleTimeout -= time.Second
	}
	conn.idleNetworkDetector.setTimeouts(handshakeTimeout, idleTimeout)
}

func (conn *quicConnection) setPingAlarm() {
	if !conn.connected() {
		return
	}
	conn.pingManager.setAlarm(conn.clock.approximateNow(), conn.visitor.shouldKeepConnectionAlive())
}

func (conn *quicConnection) setRetransmissionAlarm() {
	if !conn.connected() {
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
			if conn.retransmissionAlarm().isSet() && conn.getRetransmissionDeadline().After(conn.retransmissionAlarm().deadline()) {
				return
			}
		}
	}
	conn.retransmissionAlarm().update(conn.getRetransmissionDeadline(), alarmGranularity)
}

func (conn *quicConnection) onForwardProgressMade() {
	if !conn.connected() {
		return
	}
	if conn.isPathDegrading {
		conn.stats.numForwardProgressAfterPathDegrading++
		conn.isPathDegrading = false
	}
	if conn.sentPacketManager.unackedPackets.hasInFlightPackets() {
		conn.blackholeDetector.restartDetection(conn.getPathDegradingDeadline(), conn.getNetworkBlackholeDeadline(), conn.getPathMTUReductionDeadline())
	} else {
		conn.blackholeDetector.stopDetection(false)
	}
}

func (conn *quicConnection) onPathDegradingDetected() {
	conn.isPathDegrading = true
	conn.visitor.onPathDegrading()
	conn.stats.numPathDegrading++
}

func (conn *quicConnection) onBlackholeDetected() {
	if !conn.sentPacketManager.unackedPackets.hasInFlightPackets() {
		return
	}
	conn.closeConnection(qTooManyRTOS, "Network blackhole detected", sendConnectionClosePacket)
}

func (conn *quicConnection) onPathMTUReductionDetected() {
	conn.maybeRevertToPreviousMTU()
}

func (conn *quicConnection) onHandshakeTimeout() {
	duration := conn.clock.approximateNow().Sub(conn.stats.start)
	errorDetails := fmt.Sprintf("Handshake timeout expired after %s. Timeout:%s", deltaDebuggingValue(duration), deltaDebuggingValue(conn.idleNetworkDetector.handshakeTimeout))
	errorDetails += " " + conn.undecryptablePacketsInfo()
	conn.closeConnection(qHandshakeTimeout, errorDetails, sendConnectionClosePacket)
}

func (conn *quicConnection) onIdleNetworkDetected() {
	duration := conn.clock.approximateNow().Sub(conn.idleNetworkDetector.lastNetworkActivityTime())
	errorDetails := fmt.Sprintf("No recent network activity after %s. Timeout:%s", deltaDebuggingValue(duration), deltaDebuggingValue(conn.idleNetworkDetector.idleNetworkTimeout))
	if !conn.isHandshakeComplete() {
		errorDetails += " " + conn.undecryptablePacketsInfo()
	}
	hasConsecutivePTO := conn.sentPacketManager.consecutivePTOCount > 0
	if hasConsecutivePTO || conn.visitor.shouldKeepConnectionAlive() {
		if !hasConsecutivePTO {
			errorDetails += ", " + conn.visitor.getStreamsInfoForLogging()
		}
		conn.closeConnection(qNetworkIdleTimeout, errorDetails, sendConnectionClosePacket)
		return
	}
	conn.closeConnection(qNetworkIdleTimeout, errorDetails, conn.idleTimeoutConnectionCloseBehavior)
}

func (conn *quicConnection) onKeepAliveTimeout() {
	if conn.retransmissionAlarm().isSet() || !conn.visitor.shouldKeepConnectionAlive() {
		return
	}
	conn.sendPingAtLevel(conn.framer.getEncryptionLevelToSendApplicationData())
}

func (conn *quicConnection) getPathDegradingDeadline() time.Time {
	if !conn.shouldDetectPathDegrading() {
		return time.Time{}
	}
	return conn.clock.approximateNow().Add(conn.sentPacketManager.getPathDegradingDelay())
}

func (conn *quicConnection) shouldDetectPathDegrading() bool {
	if !conn.connected() {
		return false
	}
	return conn.isHandshakeConfirmed() && !conn.isPathDegrading
}

func (conn *quicConnection) getNetworkBlackholeDeadline() time.Time {
	if !conn.shouldDetectBlackhole() {
		return time.Time{}
	}
	blackholeDelay := conn.sentPacketManager.getNetworkBlackholeDelay(numRTOsForBlackholeDetection)
	if !conn.shouldDetectPathDegrading() {
		return conn.clock.approximateNow().Add(blackholeDelay)
	}
	return conn.clock.approximateNow().Add(calculateNetworkBlackholeDelay(blackholeDelay,
		conn.sentPacketManager.getPathDegradingDelay(), conn.sentPacketManager.ptoDelay()))
}

func calculateNetworkBlackholeDelay(blackholeDelay, pathDegradingDelay, ptoDelay time.Duration) time.Duration {
	minDelay := pathDegradingDelay + 2*ptoDelay
	return max(minDelay, blackholeDelay)
}

func (conn *quicConnection) shouldDetectBlackhole() bool {
	if !conn.connected() {
		return false
	}
	if !conn.isHandshakeConfirmed() {
		return false
	}
	// The client uses default_enable_5rto_blackhole_detection.
	return conn.isHandshakeComplete()
}

func (conn *quicConnection) getRetransmissionDeadline() time.Time {
	if !conn.isHandshakeConfirmed() && conn.stats.ptoCount == 0 &&
		conn.framer.decrypter[handshake] == nil && len(conn.undecryptablePackets) != 0 {
		return conn.clock.approximateNow().Add(alarmGranularity)
	}
	return conn.sentPacketManager.getRetransmissionTime()
}

func (conn *quicConnection) SetKeepAlivePingTimeout(keepAlivePingTimeout time.Duration) {
	conn.pingManager.setKeepAliveTimeout(keepAlivePingTimeout)
}

func (conn *quicConnection) onIdleDetectorAlarm() {
	conn.idleNetworkDetector.onAlarm()
}

func (conn *quicConnection) onPingAlarm() {
	conn.pingManager.onAlarm()
}

func (conn *quicConnection) onNetworkBlackholeDetectorAlarm() {
	conn.blackholeDetector.onAlarm()
}
