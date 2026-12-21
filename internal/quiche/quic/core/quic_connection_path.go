// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"
	"time"
)

func (conn *quicConnection) validatePath(path *pathValidationContext, now time.Time) {
	m := conn.visitor.migration
	m.validator.cancelPathValidation()
	if conn.peerIssuedCIDManager.activeConnectionIDLimit != 0 {
		next := conn.peerIssuedCIDManager.consumeOneUnusedConnectionID()
		if next == nil {
			conn.onPathValidationFailureAtClient(path)
			return
		}
		m.alternative = *next
	}
	conn.stats.numClientProbingAttempts++
	m.validator.startPathValidation(path, now)
}

func (conn *quicConnection) onPathValidationFailureAtClient(path *pathValidationContext) {
	path.writer.retryTimer.Stop()
	conn.visitor.migration.alternative = connectionIDData{}
	conn.retirePeerIssuedConnectionIDsNoLongerOnPath()
	// Validation can fail in a read callback. Retire the path now and
	// leave the blocking socket close and worker joins to the host.
	if events := conn.visitor.events.Load(); events != nil {
		path.reader.stopped = true
		events.runner.RunBlocking(path.close)
	} else {
		path.close()
	}
}

func (conn *quicConnection) sendPathChallenge(path *pathValidationContext, data []byte, now time.Time) bool {
	if conn.framer.encrypter[application] != nil && !path.writer.isWriteBlocked() {
		conn.writePathProbe(path, fPathChallenge, data, now)
	}
	return conn.err == nil
}

func (conn *quicConnection) writePathProbe(path *pathValidationContext, frameType uint64, data []byte, now time.Time) bool {
	// ScopedPeerAddressContext substitutes the alternative connection ID
	// for this packet only. It never selects a new network destination.
	saved := conn.packetCreator.serverConnectionID
	var target connectionID
	if path != nil {
		target = conn.visitor.migration.alternative.connectionID
	}
	if len(target) != len(saved) {
		if err := conn.packetCreator.packet.flushCurrentPacket(conn, now); err != nil {
			conn.visitor.fail(err, false)
			return false
		}
	}
	conn.packetCreator.setServerConnectionID(target)
	defer conn.packetCreator.setServerConnectionID(saved)
	if path == nil {
		// PATH_CHALLENGE received on an old socket after migration.
		return true
	}
	if path.writer.isWriteBlocked() {
		// A Go Write can reach the peer before its completion is posted.
		// Defer just this response until the socket returns the buffer.
		if frameType == fPathResponse && path.wroteChallenge && !path.writer.retryTimer.IsRunning() && path.pendingResponse == nil {
			path.pendingResponse = bytes.Clone(data)
		}
		return true
	}
	dst := path.writer.buffer[:conn.maxPacketLength()]
	var packet serializedPacket
	var ok bool
	if frameType == fPathChallenge {
		packet, ok = conn.packetCreator.serializePathChallengeConnectivityProbingPacket(dst, data)
	} else {
		packet, ok = conn.packetCreator.serializePathResponseConnectivityProbingPacket(dst, [][]byte{data}, true)
	}
	if !ok {
		return false
	}
	path.wroteChallenge = frameType == fPathChallenge
	path.writer.writePacket(packet.encryptedBuffer)
	conn.sentPacketManager.onPacketSent(&packet, now, false, false)
	return true
}

// The host only promotes a validated alternate path to the same peer.
// The client ID is empty. Carry even an absent reset token to the new path.
func (conn *quicConnection) updateConnectionIDsOnMigration() connectionID {
	alt := &conn.visitor.migration.alternative
	if alt.connectionID.isEmpty() {
		conn.peerResetToken = nil
	} else {
		conn.peerResetToken = bytes.Clone(alt.statelessResetToken[:])
	}
	return alt.connectionID
}

func (conn *quicConnection) migratePath(path *pathValidationContext, now time.Time) error {
	serverID := conn.updateConnectionIDsOnMigration()
	if len(conn.packetCreator.serverConnectionID) != len(serverID) {
		if err := conn.packetCreator.packet.flushCurrentPacket(conn, now); err != nil {
			return err
		}
	}
	// Hand an already serialized datagram to the old writer before the
	// receive callback can close the connection on its new socket.
	if c := &conn.coalescedPacket; c.direct != nil {
		conn.writer.writePacket(c.direct)
		*c = coalescedPacket{limit: c.limit}
	}
	conn.packetCreator.setServerConnectionID(serverID)
	conn.selfAddress = path.self
	conn.writer = path.writer
	conn.maybeClearQueuedPacketsOnPathChange()
	conn.onSuccessfulMigration(now)
	return nil
}

func (conn *quicConnection) maybeClearQueuedPacketsOnPathChange() {
	if conn.peerIssuedCIDManager.activeConnectionIDLimit != 0 && conn.hasQueuedPackets() {
		conn.clearQueuedPackets()
	}
}

func (conn *quicConnection) onSuccessfulMigration(now time.Time) {
	if conn.isPathDegrading {
		conn.onForwardProgressMade(now)
	}
	conn.visitor.migration.alternative = connectionIDData{}
	// A local port change preserves the congestion controller and RTT.
}

func (m *clientMigration) replaceRetiredConnectionID(manager *peerIssuedConnectionIDManager) {
	if m.alternative.connectionID.isEmpty() || manager.isConnectionIDActive(m.alternative.connectionID) {
		return
	}
	m.alternative = connectionIDData{}
	if next := manager.consumeOneUnusedConnectionID(); next != nil {
		m.alternative = *next
	}
}

// Connected sockets pin the peer to the resolved address. The reader
// identifies the local path, including a previous socket after migration.
func (conn *quicConnection) isDefaultPath() bool {
	s := conn.visitor
	return s == nil || s.migration == nil || s.migration.receiving == nil || s.migration.receiving == s.reader
}

func (conn *quicConnection) isAlternativePath() bool {
	s := conn.visitor
	if s == nil || s.migration == nil {
		return false
	}
	m := s.migration
	return m.validator.path != nil && m.receiving == m.validator.path.reader
}
