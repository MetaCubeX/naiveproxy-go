// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"
	"net/netip"
	"time"
)

// The peer is fixed by the connected socket. Path state outlives a
// packet creator's temporary switch to the probing connection IDs.
type pathState struct {
	selfAddress         netip.AddrPort
	clientConnectionID  connectionID
	serverConnectionID  connectionID
	statelessResetToken []byte
}

func (conn *quicConnection) getRetryTimeout(writer *chromiumPacketWriter, now time.Time) time.Time {
	if writer == conn.writer {
		return now.Add(conn.sentPacketManager.ptoDelay())
	}
	return now.Add(3 * initialRTT)
}

func (conn *quicConnection) validatePath(path *pathValidationContext, now time.Time) {
	if conn.pathValidator.hasPendingPathValidation() {
		conn.pathValidator.cancelPathValidation()
	}
	// The host supplies a new local port. This client never issues CIDs.
	alternativePath := pathState{selfAddress: path.self}
	if conn.peerIssuedCIDManager.activeConnectionIDLimit != 0 {
		next := conn.peerIssuedCIDManager.consumeOneUnusedConnectionID()
		if next == nil {
			conn.visitor.onPathValidationFailure(path)
			return
		}
		alternativePath.serverConnectionID = next.connectionID
		alternativePath.statelessResetToken = bytes.Clone(next.statelessResetToken[:])
	}
	conn.alternativePath = alternativePath
	conn.stats.numClientProbingAttempts++
	conn.pathValidator.startPathValidation(path, now)
}

func (conn *quicConnection) onPathValidationFailureAtClient() {
	conn.alternativePath = pathState{}
	conn.retirePeerIssuedConnectionIDsNoLongerOnPath()
}

func (conn *quicConnection) findOnPathConnectionIDs(reader *chromiumPacketReader) (clientID, serverID connectionID) {
	if conn.isDefaultPath(reader) {
		return conn.defaultPath.clientConnectionID, conn.defaultPath.serverConnectionID
	}
	if conn.isAlternativePath(reader) {
		return conn.alternativePath.clientConnectionID, conn.alternativePath.serverConnectionID
	}
	return "", ""
}

func (conn *quicConnection) sendPathChallenge(path *pathValidationContext, data []byte, now time.Time) bool {
	if conn.framer.encrypter[application] == nil {
		return conn.err == nil
	}
	clientID, serverID := conn.findOnPathConnectionIDs(path.reader)
	// The client probes a newly dialed socket with its own writer.
	if !path.writer.isWriteBlocked() {
		defer conn.packetCreator.scopedPeerAddressContext(clientID, serverID).restore()
		if conn.err != nil {
			return false
		}
		packet, ok := conn.packetCreator.serializePathChallengeConnectivityProbingPacket(path.writer.buffer[:], data)
		if ok {
			path.wroteChallenge = true
			conn.writePacketUsingWriter(&packet, path.writer, now, false)
		}
	}
	return conn.err == nil
}

func (conn *quicConnection) sendPathResponse(data []byte, reader *chromiumPacketReader, now time.Time) bool {
	if conn.framer.encrypter[application] == nil {
		return false
	}
	clientID, serverID := conn.findOnPathConnectionIDs(reader)
	defer conn.packetCreator.scopedPeerAddressContext(clientID, serverID).restore()
	if conn.err != nil {
		return false
	}
	if conn.isDefaultPath(reader) {
		if !conn.packetCreator.flusherAttached {
			return false
		}
		if conn.packetCreator.addPathResponseFrame(data) {
			return true
		}
		// v154 drops a reverse challenge if a preceding PATH_RESPONSE
		// in this packet just promoted the socket. Retain it until
		// WriteToNewSocket releases the forced block, unless the writer
		// already owns a different probe.
		path := conn.lastReceivedPacketInfo.validatedPath
		if path != nil && path.reader == reader && path.writer.forceWriteBlocked &&
			path.writer.packet == nil && path.pendingResponse == nil && conn.err == nil {
			path.pendingResponse = bytes.Clone(data)
		}
		return false
	}
	if !conn.isAlternativePath(reader) {
		return true
	}
	path := conn.pathValidator.path
	writer := path.writer
	if writer.isWriteBlocked() {
		// A Go Write may have reached the peer before its completion is posted.
		if path.wroteChallenge && !writer.retryTimer.IsRunning() && path.pendingResponse == nil {
			path.pendingResponse = bytes.Clone(data)
		}
		return true
	}
	packet, ok := conn.packetCreator.serializePathResponseConnectivityProbingPacket(writer.buffer[:], [][]byte{data}, true)
	if !ok {
		return false
	}
	path.wroteChallenge = false
	conn.writePacketUsingWriter(&packet, writer, now, false)
	return true
}

func (conn *quicConnection) writePacketUsingWriter(packet *serializedPacket, writer *chromiumPacketWriter, now time.Time, measureRTT bool) {
	writer.writePacket(packet.encryptedBuffer)
	conn.sentPacketManager.onPacketSent(packet, now, false, measureRTT)
}

// This client promotes only the validated alternative path to the same peer.
func (conn *quicConnection) updateConnectionIDsOnMigration() bool {
	// v154 would promote an empty CID when both IDs were retired and
	// only the default path got a replacement. Keep that path instead.
	if conn.peerIssuedCIDManager.activeConnectionIDLimit != 0 && conn.alternativePath.serverConnectionID.isEmpty() {
		return false
	}
	conn.defaultPath.clientConnectionID = conn.alternativePath.clientConnectionID
	conn.defaultPath.serverConnectionID = conn.alternativePath.serverConnectionID
	conn.defaultPath.statelessResetToken = conn.alternativePath.statelessResetToken
	return true
}

func (conn *quicConnection) migratePath(path *pathValidationContext, now time.Time) bool {
	if conn.err != nil {
		return false
	}
	if !conn.updateConnectionIDsOnMigration() {
		return false
	}
	if len(conn.packetCreator.serverConnectionID) != len(conn.defaultPath.serverConnectionID) {
		conn.packetCreator.flushCurrentPacket()
		if conn.err != nil {
			return false
		}
	}
	conn.packetCreator.clientConnectionID = conn.defaultPath.clientConnectionID
	conn.packetCreator.setServerConnectionID(conn.defaultPath.serverConnectionID)
	conn.defaultPath.selfAddress = path.self
	if conn.writer != path.writer {
		conn.setQuicPacketWriter(path.writer)
	}
	conn.maybeClearQueuedPacketsOnPathChange()
	conn.onSuccessfulMigration(now)
	return true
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
	if conn.defaultPath.selfAddress == conn.alternativePath.selfAddress {
		conn.alternativePath = pathState{}
	}
	// A local port change preserves the congestion controller and RTT.
}

// Connected sockets pin the peer to the resolved address. The reader
// identifies the local path, including a previous socket after migration.
func (conn *quicConnection) isDefaultPath(reader *chromiumPacketReader) bool {
	return reader == nil || conn.visitor == nil || reader == conn.visitor.reader
}

func (conn *quicConnection) isAlternativePath(reader *chromiumPacketReader) bool {
	return conn.pathValidator.path != nil && reader == conn.pathValidator.path.reader
}
