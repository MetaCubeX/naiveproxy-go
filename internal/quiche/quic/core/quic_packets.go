// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_packets.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

const defaultLongHeaderLengthLength = 2

// The proxy is always the client. The server sends its own connection ID as
// source, and the client's as destination.
func (header *packetHeader) getServerConnectionIDAsRecipient() connectionID {
	return header.sourceConnectionID
}

func (header *packetHeader) getClientConnectionIDAsRecipient() connectionID {
	return header.destinationConnectionID
}

func getIncludedConnectionIDLength(id connectionID, included connectionIDIncluded) int {
	if included == connectionIDPresent {
		return len(id)
	}
	return 0
}

func (header *packetHeader) getIncludedDestinationConnectionIDLength() int {
	return getIncludedConnectionIDLength(header.destinationConnectionID, header.destinationConnectionIDIncluded)
}

func (header *packetHeader) getIncludedSourceConnectionIDLength() int {
	return getIncludedConnectionIDLength(header.sourceConnectionID, header.sourceConnectionIDIncluded)
}

func (header *packetHeader) getPacketHeaderSize() int {
	return getPacketHeaderSize(header.getIncludedDestinationConnectionIDLength(), header.getIncludedSourceConnectionIDLength(),
		header.versionFlag, header.packetNumberLength, header.retryTokenLengthLength,
		len(header.retryToken), header.lengthLength)
}

func getPacketHeaderSize(destinationConnectionIDLength, sourceConnectionIDLength int, includeVersion bool,
	packetNumberLength, retryTokenLengthLength uint8, retryTokenLength int, lengthLength uint8) int {
	if includeVersion {
		size := packetHeaderTypeSize + connectionIDLengthSize + destinationConnectionIDLength +
			sourceConnectionIDLength + int(packetNumberLength) + quicVersionSize
		size += connectionIDLengthSize
		size += int(retryTokenLengthLength) + retryTokenLength + int(lengthLength)
		return size
	}
	return packetHeaderTypeSize + destinationConnectionIDLength + int(packetNumberLength)
}

type packetHeader struct {
	destinationConnectionID         connectionID
	possibleStatelessResetToken     [statelessResetTokenLength]byte
	packetNumber                    uint64
	packetNumberLength              uint8
	form                            packetHeaderFormat
	typeByte                        byte
	destinationConnectionIDIncluded connectionIDIncluded
	sourceConnectionIDIncluded      connectionIDIncluded
	versionFlag                     bool
	hasPossibleStatelessResetToken  bool
	spinBit                         bool
	version                         parsedQuicVersion
	sourceConnectionID              connectionID
	remainingPacketLength           uint64
	retryToken                      []byte
	longPacketType                  quicLongHeaderType
	lengthLength                    uint8
	retryTokenLengthLength          uint8
}

func newPacketHeader() packetHeader {
	return packetHeader{
		packetNumber:                    noPacketNumber,
		packetNumberLength:              4,
		form:                            googleQuicQ043Packet,
		destinationConnectionIDIncluded: connectionIDPresent,
		sourceConnectionIDIncluded:      connectionIDAbsent,
		version:                         versionUnsupported,
		longPacketType:                  initialPacket,
	}
}

type versionNegotiationPacket struct {
	connectionID connectionID
	versions     []parsedQuicVersion
}

// serializedPacket borrows the ciphertext until WritePacket. Only the
// retransmittable frame offsets transfer to the unacked packet map.
type serializedPacket struct {
	encryptedBuffer       []byte
	retransmittableFrames []frameRecord
	// Only Initial packets need full non-retransmittable frames for
	// serialization a second time during datagram coalescing.
	nonretransmittableFrames     []quicFrame
	hasCryptoHandshake           bool
	packetNumber                 uint64
	packetNumberLength           uint8
	encryptionLevel              encryptionLevel
	hasAck, hasAckECN            bool
	transmissionType             transmissionType
	largestAcked                 uint64
	hasAckFrequency, hasDatagram bool
	fate                         serializedPacketFate
	bytesNotRetransmitted        uint64
}

// The IETF client does not write STOP_WAITING. A slice owns the encrypted
// buffer and carries its length, including the AEAD tag.
func newSerializedPacket(number uint64, packetNumberLength uint8, encrypted []byte, hasAck bool) serializedPacket {
	return serializedPacket{
		encryptedBuffer:    encrypted,
		packetNumber:       number,
		packetNumberLength: packetNumberLength,
		encryptionLevel:    initial,
		hasAck:             hasAck,
		transmissionType:   notRetransmission,
		largestAcked:       noPacketNumber,
		fate:               sendToWriter,
	}
}

// Coalescing calls CopySerializedPacket with copy_buffer=false. Preserve
// the Initial packet number, its width and a private copy of the frames,
// while retaining the encrypted slice only for its length.
func copySerializedPacket(packet *packetBuilder) *packetBuilder {
	c := *packet
	c.queuedFrames = make([]quicFrame, 0, len(packet.retransmittableFrames))
	for _, frame := range packet.queuedFrames {
		if isRetransmittableFrame(frame.typ) {
			c.queuedFrames = append(c.queuedFrames, copyQuicFrame(frame))
		}
	}
	c.retransmittableFrames = append([]frameRecord(nil), packet.retransmittableFrames...)
	c.nonretransmittableFrames = copyQuicFrames(packet.nonretransmittableFrames)
	return &c
}
