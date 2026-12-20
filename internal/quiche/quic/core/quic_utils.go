// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_utils.cc in NaiveProxy v154.0.8037.49-5.

package core

func retransmissionTypeToPacketState(typ transmissionType) sentPacketState {
	switch typ {
	case allZeroRTTRetransmission:
		return unackable
	case handshakeRetransmission:
		return handshakeRetransmitted
	case lossRetransmission:
		return packetLost
	case ptoRetransmission:
		return ptoRetransmitted
	case pathRetransmission:
		return notContributingRTT
	case allInitialRetransmission:
		return unackable
	default:
		return unackable
	}
}

func isAckable(state sentPacketState) bool {
	return state != neverSent && state != packetAcked && state != unackable
}

// Internal frame types are the on-wire IETF codes. All four ACK wire
// types represent the same QUICHE ACK_FRAME. STOP_WAITING and legacy
// MTU_DISCOVERY are not sent on this connection.
func isRetransmittableFrame(frameType uint64) bool {
	switch frameType {
	case fAck, fAckECN, fAckReceiveTimestamps, fAckReceiveTimestampsECN,
		fPadding, fPathChallenge, fPathResponse, fImmediateAck:
		return false
	default:
		return true
	}
}

func isHandshakeFrame(frame quicFrame) bool { return frame.typ == fCrypto }

// Stream IDs below use IETF QUIC from the client's perspective.
func isClientInitiatedStreamID(id uint32) bool {
	if id == invalidStreamID {
		return false
	}
	return id%2 == 0
}

func isServerInitiatedStreamID(id uint32) bool {
	if id == invalidStreamID {
		return false
	}
	return id%2 != 0
}

func isOutgoingStreamID(id uint32) bool {
	return !isServerInitiatedStreamID(id)
}

func isBidirectionalStreamID(id uint32) bool {
	return id%4 < 2
}

func getStreamType(id uint32, peerInitiated bool) streamType {
	if isBidirectionalStreamID(id) {
		return bidirectional
	}
	if peerInitiated {
		return readUnidirectional
	}
	return writeUnidirectional
}

func isConnectionIDLengthValidForVersion(connectionIDLength int, transportVersion parsedQuicVersion) bool {
	if uint(connectionIDLength) > 255 {
		return false
	}
	if transportVersion == versionUnsupported || transportVersion == versionReservedForNegotiation {
		return true
	}
	connectionIDLength8 := uint8(connectionIDLength)
	if !transportVersion.isIETFQuic() {
		return connectionIDLength8 == defaultConnectionIDLength
	}
	return connectionIDLength8 <= maxConnectionIDLength
}

func isConnectionIDValidForVersion(id connectionID, transportVersion parsedQuicVersion) bool {
	return isConnectionIDLengthValidForVersion(len(id), transportVersion)
}

func getPacketNumberSpace(level encryptionLevel) packetNumberSpace {
	switch level {
	case initial:
		return initialData
	case handshake:
		return handshakeData
	case earlyData, application:
		return applicationData
	default:
		return spaceCount
	}
}

func getEncryptionLevelToSendAckOfSpace(space packetNumberSpace) encryptionLevel {
	switch space {
	case initialData:
		return initial
	case handshakeData:
		return handshake
	case applicationData:
		return application
	default:
		return levelCount
	}
}
