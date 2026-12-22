// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_types.{cc,h} in NaiveProxy v154.0.8037.49-5.

package core

import (
	"strconv"
	"time"
)

const statelessResetTokenLength = 16
const pathFrameBufferSize = 8

type pathFrameBuffer = [pathFrameBufferSize]byte

// A socket error completes on the network sequence. The batch writer
// returns only the three non-error statuses synchronously.
type writeStatus int16

const (
	writeStatusOK writeStatus = iota
	writeStatusBlocked
	writeStatusBlockedDataBuffered
)

func isWriteBlockedStatus(status writeStatus) bool {
	return status == writeStatusBlocked || status == writeStatusBlockedDataBuffered
}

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

const (
	noRetransmittableData  = false
	hasRetransmittableData = true
)

const (
	notHandshake = false
	isHandshake  = true
)

// Perspective identifies the client or server side of a QUIC connection.
type Perspective uint8

const (
	IsServer Perspective = iota
	IsClient
)

type connectionCloseBehavior uint8

const (
	silentClose connectionCloseBehavior = 0
	// Only a server serializes a close packet for a silent timeout.
	sendConnectionClosePacket connectionCloseBehavior = 2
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

type writeStreamDataResult int32

const (
	writeSuccess writeStreamDataResult = iota
	streamMissing
	writeFailed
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

type ackResult int32

const (
	packetsNewlyAcked ackResult = iota
	noPacketsNewlyAcked
	unsentPacketsAcked
	unackablePacketsAcked
	packetsAckedInWrongPacketNumberSpace
)

type newConnectionIDResult uint8

const (
	newConnectionIDOK newConnectionIDResult = iota
	newConnectionIDDuplicateFrame
	newConnectionIDProtocolViolation
)

type serializedPacketFate uint8

const (
	discardPacket serializedPacketFate = iota
	coalescePacket
	bufferPacket
	sendToWriter
)

type handshakeState int32

const (
	handshakeStart handshakeState = iota
	handshakeProcessed
	handshakeComplete
	handshakeConfirmed
)

type ecnCounts struct{ ect0, ect1, ce uint64 }
