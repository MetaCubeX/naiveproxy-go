// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_framer.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"fmt"
	"time"
)

// ACK ranges are delivered while reading a frame. The connection validates
// the largest acknowledged packet before the framer reads the block count.
type quicFramerVisitor interface {
	onStreamFrame(quicFrame) error
	onCryptoFrame(quicFrame) error
	onAckFrameStart(largestAcked uint64, ackDelayTime time.Duration) error
	onAckRange(start, end uint64) bool
	onAckFrameEnd(start uint64, counts *ecnCounts) error
	onPaddingFrame(quicFrame) error
	onPingFrame(quicFrame) error
	onRSTStreamFrame(quicFrame) error
	onConnectionCloseFrame(quicFrame) error
	onStopSendingFrame(quicFrame) error
	onPathChallengeFrame(quicFrame) error
	onPathResponseFrame(quicFrame) error
	onWindowUpdateFrame(quicFrame) error
	onBlockedFrame(quicFrame) error
	onNewConnectionIDFrame(quicFrame) error
	onRetireConnectionIDFrame(quicFrame) error
	onNewTokenFrame(quicFrame) error
	onDatagramFrame(quicFrame) error
	onHandshakeDoneFrame(quicFrame) error
	onAckFrequencyFrame(quicFrame) error
	onImmediateAckFrame(quicFrame) error
	onMaxStreamsFrame(quicFrame) error
	onStreamsBlockedFrame(quicFrame) error
}

type quicFramer struct {
	detailedError                 string
	visitor                       *quicConnection
	errorCode                     quicErrorCode
	largestDecryptedPacketNumbers [spaceCount]uint64
	version                       parsedQuicVersion
	supportedVersions             [1]parsedQuicVersion
	decrypter                     [levelCount]*packetCrypter
	encrypter                     [levelCount]*packetCrypter

	supportKeyUpdateForConnection            bool
	currentKeyPhaseBit                       bool
	keyUpdatePerformed                       bool
	currentKeyPhaseFirstReceivedPacketNumber uint64
	potentialPeerKeyUpdateAttemptCount       uint64
	previousDecrypter                        *packetCrypter
	nextDecrypter                            *packetCrypter

	dataProducer                                *Session
	isProcessingPacket                          bool
	expectedClientConnectionIDLength            uint8
	dropIncomingRetryPackets                    bool
	lastWrittenPacketNumberLength               int
	peerAckDelayExponent, localAckDelayExponent uint32
	currentFrameType, previousFrameType         uint64
}

func newQuicFramer() *quicFramer {
	q := &quicFramer{
		supportedVersions:                        [1]parsedQuicVersion{supportedQuicVersionForProxying},
		currentKeyPhaseFirstReceivedPacketNumber: noPacketNumber,
		localAckDelayExponent:                    defaultAckDelayExponent,
		peerAckDelayExponent:                     defaultAckDelayExponent,
	}
	q.version = q.supportedVersions[0]
	for i := range q.largestDecryptedPacketNumbers {
		q.largestDecryptedPacketNumbers[i] = noPacketNumber
	}
	return q
}

func (q *quicFramer) hasAnEncrypterForSpace(space packetNumberSpace) bool {
	switch space {
	case initialData:
		return q.encrypter[initial] != nil
	case handshakeData:
		return q.encrypter[handshake] != nil
	case applicationData:
		return q.encrypter[earlyData] != nil || q.encrypter[application] != nil
	}
	return false
}

func (q *quicFramer) getEncryptionLevelToSendApplicationData() encryptionLevel {
	if !q.hasAnEncrypterForSpace(applicationData) {
		return levelCount
	}
	if q.encrypter[application] != nil {
		return application
	}
	return earlyData
}

func (q *quicFramer) processPacket(packet []byte) (processed bool, err error) {
	q.isProcessingPacket = true
	processed, err = q.processPacketInternal(packet)
	q.isProcessingPacket = false
	return processed, err
}

func (q *quicFramer) processPacketInternal(packet []byte) (bool, error) {
	reader := newReader(packet)
	q.visitor.onPacket()

	var header packetHeader
	if !q.processIETFPacketHeader(&reader, &header) {
		return false, q.raiseError(qInvalidPacketHeader)
	}
	if !q.visitor.onUnauthenticatedPublicHeader(&header) {
		return true, nil
	}
	if isVersionNegotiation(&header) {
		return q.processVersionNegotiationPacket(&reader, &header)
	}
	if header.versionFlag && header.version != q.version {
		q.detailedError = "Client received unexpected version."
		return false, q.raiseError(qPacketWrongVersion)
	}

	var rv bool
	var err error
	if header.longPacketType == retryPacket {
		rv, err = q.processRetryPacket(&reader, &header)
	} else if len(packet) <= maxIncomingPacketSize {
		var buffer [maxIncomingPacketSize]byte
		rv, err = q.processIETFDataPacket(&reader, &header, packet, buffer[:])
	} else {
		largeBuffer := make([]byte, len(packet))
		rv, err = q.processIETFDataPacket(&reader, &header, packet, largeBuffer)
	}
	return rv, err
}

func (q *quicFramer) processIETFDataPacket(encryptedReader *dataReader, header *packetHeader, packet, decryptedBuffer []byte) (bool, error) {
	header.lengthLength = 0
	header.remainingPacketLength = 0
	if header.form == ietfShortHeaderPacket {
		remaining := encryptedReader.PeekRemainingPayload()
		if len(remaining) >= len(header.possibleStatelessResetToken) {
			header.hasPossibleStatelessResetToken = true
			copy(header.possibleStatelessResetToken[:],
				remaining[len(remaining)-len(header.possibleStatelessResetToken):])
		}
	}
	if !q.maybeProcessIETFLength(encryptedReader, header) {
		return false, q.raiseError(qInvalidPacketHeader)
	}

	// Version negotiation and Retry have already been dispatched. All
	// data packets on this client use IETF packet number spaces.
	var associatedData []byte
	pnSpace := header.getPacketNumberSpace()
	if pnSpace == spaceCount {
		return false, q.raiseError(qInvalidPacketHeader)
	}
	basePacketNumber := q.largestDecryptedPacketNumbers[pnSpace]
	var fullPacketNumber uint64
	hpRemovalFailed := false
	expectedDecryptionLevel := header.getEncryptionLevel()
	decrypter := q.decrypter[expectedDecryptionLevel]
	if decrypter == nil {
		hpRemovalFailed = true
	} else {
		var ok bool
		associatedData, ok = removeHeaderProtection(encryptedReader, header, basePacketNumber,
			decrypter, &fullPacketNumber, decryptedBuffer)
		hpRemovalFailed = !ok
	}
	if hpRemovalFailed || !isValidFullPacketNumber(fullPacketNumber, q.version) {
		if q.isIETFStatelessResetPacket(header) {
			return true, q.visitor.onAuthenticatedIETFStatelessResetPacket()
		}
		if hpRemovalFailed {
			decryptionLevel := header.getEncryptionLevel()
			hasDecryptionKey := q.decrypter[decryptionLevel] != nil
			if err := q.visitor.onUndecryptablePacket(encryptedReader.FullPayload(),
				decryptionLevel, hasDecryptionKey); err != nil {
				return false, err
			}
			missingKey := ""
			if !hasDecryptionKey {
				missingKey = " (missing key)"
			}
			q.detailedError = fmt.Sprintf("Unable to decrypt %s header protection%s.",
				decryptionLevel, missingKey)
			return false, q.raiseError(qDecryptionFailure)
		}
		q.detailedError = "packet numbers cannot be 0."
		return false, q.raiseError(qInvalidPacketHeader)
	}
	header.packetNumber = fullPacketNumber
	if err := q.visitor.onUnauthenticatedHeader(); err != nil {
		q.detailedError = "Visitor asked to stop processing of unauthenticated header."
		return false, err
	}
	encrypted := encryptedReader.ReadRemainingPayload()
	var decryptedLevel encryptionLevel
	decrypted, err := q.decryptPayload(encrypted, associatedData, header,
		decryptedBuffer[len(associatedData):], &decryptedLevel)
	if err != nil {
		return false, err
	}
	if decrypted == nil {
		if q.isIETFStatelessResetPacket(header) {
			return true, q.visitor.onAuthenticatedIETFStatelessResetPacket()
		}
		decryptionLevel := header.getEncryptionLevel()
		hasDecryptionKey := q.decrypter[decryptionLevel] != nil
		if err := q.visitor.onUndecryptablePacket(encryptedReader.FullPayload(),
			decryptionLevel, hasDecryptionKey); err != nil {
			return false, err
		}
		missingKey := ""
		if !hasDecryptionKey {
			missingKey = " (missing key)"
		}
		q.detailedError = fmt.Sprintf(
			"Unable to decrypt %s payload with reconstructed packet number %s (largest decrypted was %s)%s.",
			decryptionLevel, packetNumberToString(header.packetNumber),
			packetNumberToString(basePacketNumber), missingKey)
		return false, q.raiseError(qDecryptionFailure)
	}
	if len(packet) > maxIncomingPacketSize {
		q.detailedError = "Packet too large."
		return false, q.raiseError(qPacketTooLarge)
	}
	reader := newReader(decrypted)
	updateMaxPacketNumber(&q.largestDecryptedPacketNumbers[getPacketNumberSpace(decryptedLevel)], header.packetNumber)
	if !q.visitor.onPacketHeader(header) {
		return true, nil
	}
	q.currentFrameType = 0
	q.previousFrameType = 0
	err = q.processIETFFrameData(&reader, header, decryptedLevel, q.visitor)
	q.currentFrameType = 0
	q.previousFrameType = 0
	if err != nil && err != stopPacketProcessing {
		return false, err
	}
	return true, q.visitor.onPacketComplete()
}

func (q *quicFramer) isIETFStatelessResetPacket(header *packetHeader) bool {
	return header.form == ietfShortHeaderPacket &&
		header.hasPossibleStatelessResetToken &&
		q.visitor.isValidStatelessResetToken(header.possibleStatelessResetToken[:])
}

func (q *quicFramer) raiseError(code quicErrorCode) error {
	q.errorCode = code
	if q.visitor != nil {
		return q.visitor.onError(q)
	}
	return nil
}
