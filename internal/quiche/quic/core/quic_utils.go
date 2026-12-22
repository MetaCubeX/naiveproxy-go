// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_utils.cc in NaiveProxy v154.0.8037.49-5.

package core

func isAckable(state sentPacketState) bool {
	return state != neverSent && state != packetAcked && state != unackable
}

func isRetransmittableFrame(frameType quicFrameType) bool {
	switch frameType {
	case frameAck, framePadding, frameStopWaiting, frameMTUDiscovery,
		framePathChallenge, framePathResponse, frameImmediateAck:
		return false
	default:
		return true
	}
}

func isHandshakeFrame(frame quicFrame) bool { return frame.typ == frameCrypto }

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

// Stream IDs below use IETF QUIC from the client's perspective.
func getInvalidStreamID() uint32 { return maxQuicStreamID }

func isClientInitiatedStreamID(id uint32) bool {
	if id == getInvalidStreamID() {
		return false
	}
	return id%2 == 0
}

func isServerInitiatedStreamID(id uint32) bool {
	if id == getInvalidStreamID() {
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

func streamIDDelta() uint32 { return 4 }

func getFirstBidirectionalStreamID(perspective Perspective) uint32 {
	if perspective == IsClient {
		return 0
	}
	return 1
}

func getFirstUnidirectionalStreamID(perspective Perspective) uint32 {
	if perspective == IsClient {
		return 2
	}
	return 3
}

// CreateRandomConnectionID uses the default length for a new client connection.
func CreateRandomConnectionID(random *QuicheRandom) (connectionID, error) {
	var id [defaultConnectionIDLength]byte
	if err := random.randBytes(id[:]); err != nil {
		return "", err
	}
	return connectionID(id[:]), nil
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

func getMaxStreamCount() uint32 {
	return (maxQuicStreamCount >> 2) + 1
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

// Go 1.20 equivalents of std::min and std::max for QUIC counts and deltas.
func min[T ~int | ~int64 | ~uint | ~uint32 | ~uint64](a, b T) T {
	if b < a {
		return b
	}
	return a
}

func max[T ~int | ~int64 | ~uint32 | ~uint64](a, b T) T {
	if a < b {
		return b
	}
	return a
}
