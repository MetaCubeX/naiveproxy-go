// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_types.{cc,h} in NaiveProxy v154.0.8037.49-5.

package core

import (
	"strconv"
	"time"
)

const statelessResetTokenLength = 16

type transmissionType int8

const (
	notRetransmission transmissionType = iota
	handshakeRetransmission
	allZeroRTTRetransmission
	lossRetransmission
	ptoRetransmission
	pathRetransmission
	allInitialRetransmission
)

// QuicFrameType is the in-memory tag. A single frame type may have
// several IETF encodings. Only the framer selects or parses those codes.
type quicFrameType uint8

const (
	framePadding quicFrameType = iota
	frameRSTStream
	frameConnectionClose
	frameGoAway
	frameWindowUpdate
	frameBlocked
	frameStopWaiting
	framePing
	frameCrypto
	frameHandshakeDone
	frameStream
	frameAck
	frameMTUDiscovery
	frameNewConnectionID
	frameMaxStreams
	frameStreamsBlocked
	framePathResponse
	framePathChallenge
	frameStopSending
	frameDatagram
	frameNewToken
	frameRetireConnectionID
	frameAckFrequency
	frameImmediateAck
	frameResetStreamAt
)

func isIETFAckFrame(frameType uint64) bool {
	switch frameType {
	case fAck, fAckECN, fAckReceiveTimestamps, fAckReceiveTimestampsECN:
		return true
	default:
		return false
	}
}

const ietfStreamFrameTypeMask = 0xfffffffffffffff8

func isIETFStreamFrame(frameType uint64) bool {
	return frameType&ietfStreamFrameTypeMask == fStream
}

// Perspective identifies the client or server side of a QUIC connection.
type Perspective uint8

const (
	IsServer Perspective = iota
	IsClient
)

type encryptionLevel int8

const (
	initial encryptionLevel = iota
	handshake
	earlyData
	application
	levelCount
)

func encryptionLevelIsValid(level encryptionLevel) bool {
	return initial <= level && level < levelCount
}

// EncryptionLevelToString.
func (level encryptionLevel) String() string {
	switch level {
	case initial:
		return "ENCRYPTION_INITIAL"
	case handshake:
		return "ENCRYPTION_HANDSHAKE"
	case earlyData:
		return "ENCRYPTION_ZERO_RTT"
	case application:
		return "ENCRYPTION_FORWARD_SECURE"
	default:
		return "Unknown(" + strconv.Itoa(int(level)) + ")"
	}
}

type newConnectionIDResult uint8

const (
	newConnectionIDOK newConnectionIDResult = iota
	newConnectionIDDuplicateFrame
	newConnectionIDProtocolViolation
)

// The client uses two of the ConnectionCloseBehavior values. Only a
// silent close skips serialization of the CONNECTION_CLOSE packet.
const (
	silentClose               = true
	sendConnectionClosePacket = false
)

const (
	noRetransmittableData  = false
	hasRetransmittableData = true
)

const (
	notHandshake = false
	isHandshake  = true
)

type sentPacketState uint8

const (
	outstanding sentPacketState = iota
	neverSent
	packetAcked
	unackable
	neutered
	handshakeRetransmitted
	packetLost
	ptoRetransmitted
	notContributingRTT
)

type packetHeaderFormat uint8

const (
	ietfLongHeaderPacket packetHeaderFormat = iota
	ietfShortHeaderPacket
	googleQuicQ043Packet
)

type quicLongHeaderType uint8

const (
	versionNegotiation quicLongHeaderType = iota
	initialPacket
	zeroRTTProtected
	handshakePacket
	retryPacket
	invalidPacketType
)

const (
	flagKeyPhaseBit = 1 << 2
	flagSpinBit     = 1 << 5
	flagFixedBit    = 1 << 6
	flagLongHeader  = 1 << 7
)

// QUIC v1 carries CRYPTO in frames outside the stream ID space.
type streamType uint8

const (
	bidirectional streamType = iota
	writeUnidirectional
	readUnidirectional
)

type packetNumberSpace uint8

const (
	initialData packetNumberSpace = iota
	handshakeData
	applicationData
	spaceCount
)

const maxStreamCount = (maxQuicStreamCount >> 2) + 1

type serializedPacketFate uint8

const (
	discardPacket serializedPacketFate = iota
	coalescePacket
	bufferPacket
	sendToWriter
)

type writeStreamDataResult int32

const (
	writeSuccess writeStreamDataResult = iota
	streamMissing
	writeFailed
)

type ackedPacket struct {
	packetNumber     uint64
	bytesAcked       uint16
	spuriousLoss     bool
	receiveTimestamp time.Time
}

type lostPacket struct {
	packetNumber uint64
	bytesLost    uint16
}

type handshakeState int32

const (
	handshakeStart handshakeState = iota
	handshakeProcessed
	handshakeComplete
	handshakeConfirmed
)
