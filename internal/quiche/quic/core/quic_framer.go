// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_framer.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"fmt"
	"time"
)

// A false visitor result stops delivery of this packet. Parsing succeeded
// unless an ACK callback rejected a range or the frame itself. The connection
// owns its close reason independently of the framer's parse result.
type quicFramerVisitor interface {
	onStreamFrame(quicFrame) bool
	onCryptoFrame(quicFrame) bool
	onAckFrameStart(largestAcked uint64, ackDelayTime time.Duration) bool
	onAckRange(start, end uint64) bool
	onAckFrameEnd(start uint64, counts *ecnCounts) bool
	onPaddingFrame(quicFrame) bool
	onPingFrame(quicFrame) bool
	onRSTStreamFrame(quicFrame) bool
	onConnectionCloseFrame(quicFrame) bool
	onStopSendingFrame(quicFrame) bool
	onPathChallengeFrame(quicFrame) bool
	onPathResponseFrame(quicFrame) bool
	onWindowUpdateFrame(quicFrame) bool
	onBlockedFrame(quicFrame) bool
	onNewConnectionIDFrame(quicFrame) bool
	onRetireConnectionIDFrame(quicFrame) bool
	onNewTokenFrame(quicFrame) bool
	onDatagramFrame(quicFrame) bool
	onHandshakeDoneFrame(quicFrame) bool
	onAckFrequencyFrame(quicFrame) bool
	onImmediateAckFrame(quicFrame) bool
	onMaxStreamsFrame(quicFrame) bool
	onStreamsBlockedFrame(quicFrame) bool
}

type quicFramer struct {
	detailedError                 string
	visitor                       *quicConnection
	errorCode                     QuicErrorCode
	largestDecryptedPacketNumbers [spaceCount]uint64
	version                       parsedQuicVersion
	supportedVersions             [1]parsedQuicVersion
	decrypter                     [levelCount]*quicCrypter
	encrypter                     [levelCount]*quicCrypter

	supportKeyUpdateForConnection            bool
	currentKeyPhaseBit                       bool
	keyUpdatePerformed                       bool
	currentKeyPhaseFirstReceivedPacketNumber uint64
	potentialPeerKeyUpdateAttemptCount       uint64
	previousDecrypter                        *quicCrypter
	nextDecrypter                            *quicCrypter

	// QuicSession is the client's sole QuicStreamFrameDataProducer.
	// Keeping it concrete lets the packet writer stay on the stack.
	dataProducer                                *Session
	isProcessingPacket                          bool
	expectedClientConnectionIDLength            uint8
	dropIncomingRetryPackets                    bool
	lastWrittenPacketNumberLength               int
	peerAckDelayExponent, localAckDelayExponent uint32
	currentFrameType, previousFrameType         uint64

	// ProcessPacket is non-reentrant. Frame visitors borrow plaintext only
	// for the duration of the call. Keep QUICHE's stack scratch space here
	// so passing it to the decrypter does not allocate on every packet.
	buffer [maxIncomingPacketSize]byte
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

func (q *quicFramer) processPacket(packet []byte) bool {
	q.isProcessingPacket = true
	result := q.processPacketInternal(packet)
	q.isProcessingPacket = false
	return result
}

func (q *quicFramer) processPacketInternal(packet []byte) bool {
	reader := newReader(packet)
	q.visitor.onPacket()

	var header packetHeader
	if !q.processIETFPacketHeader(&reader, &header) {
		return q.raiseError(qInvalidPacketHeader)
	}
	if !q.visitor.onUnauthenticatedPublicHeader(&header) {
		return true
	}
	if isVersionNegotiation(&header) {
		return q.processVersionNegotiationPacket(&reader, &header)
	}
	if header.versionFlag && header.version != q.version {
		q.detailedError = "Client received unexpected version."
		return q.raiseError(qPacketWrongVersion)
	}

	var rv bool
	if header.longPacketType == retryPacket {
		rv = q.processRetryPacket(&reader, &header)
	} else if len(packet) <= maxIncomingPacketSize {
		rv = q.processIETFDataPacket(&reader, &header, packet, q.buffer[:])
	} else {
		largeBuffer := make([]byte, len(packet))
		rv = q.processIETFDataPacket(&reader, &header, packet, largeBuffer)
	}
	return rv
}

func (q *quicFramer) processIETFDataPacket(encryptedReader *dataReader, header *packetHeader, packet, decryptedBuffer []byte) bool {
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
		return q.raiseError(qInvalidPacketHeader)
	}

	// Version negotiation and Retry have already been dispatched. All
	// data packets on this client use IETF packet number spaces.
	var associatedData []byte
	pnSpace := header.getPacketNumberSpace()
	if pnSpace == spaceCount {
		return q.raiseError(qInvalidPacketHeader)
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
			q.visitor.onAuthenticatedIETFStatelessResetPacket()
			return true
		}
		if hpRemovalFailed {
			decryptionLevel := header.getEncryptionLevel()
			hasDecryptionKey := q.decrypter[decryptionLevel] != nil
			q.visitor.onUndecryptablePacket(encryptedReader.FullPayload(), decryptionLevel, hasDecryptionKey)
			missingKey := ""
			if !hasDecryptionKey {
				missingKey = " (missing key)"
			}
			q.detailedError = fmt.Sprintf("Unable to decrypt %s header protection%s.",
				decryptionLevel, missingKey)
			return q.raiseError(qDecryptionFailure)
		}
		q.detailedError = "packet numbers cannot be 0."
		return q.raiseError(qInvalidPacketHeader)
	}
	header.packetNumber = fullPacketNumber
	if !q.visitor.onUnauthenticatedHeader() {
		q.detailedError = "Visitor asked to stop processing of unauthenticated header."
		return false
	}
	encrypted := encryptedReader.ReadRemainingPayload()
	var decryptedLevel encryptionLevel
	decrypted, success := q.decryptPayload(encrypted, associatedData, header,
		decryptedBuffer[len(associatedData):], &decryptedLevel)
	if !success {
		if q.isIETFStatelessResetPacket(header) {
			q.visitor.onAuthenticatedIETFStatelessResetPacket()
			return true
		}
		decryptionLevel := header.getEncryptionLevel()
		hasDecryptionKey := q.decrypter[decryptionLevel] != nil
		q.visitor.onUndecryptablePacket(encryptedReader.FullPayload(), decryptionLevel, hasDecryptionKey)
		missingKey := ""
		if !hasDecryptionKey {
			missingKey = " (missing key)"
		}
		q.detailedError = fmt.Sprintf(
			"Unable to decrypt %s payload with reconstructed packet number %s (largest decrypted was %s)%s.",
			decryptionLevel, packetNumberToString(header.packetNumber),
			packetNumberToString(basePacketNumber), missingKey)
		return q.raiseError(qDecryptionFailure)
	}
	if len(packet) > maxIncomingPacketSize {
		q.detailedError = "Packet too large."
		return q.raiseError(qPacketTooLarge)
	}
	reader := newReader(decrypted)
	updateMaxPacketNumber(&q.largestDecryptedPacketNumbers[getPacketNumberSpace(decryptedLevel)], header.packetNumber)
	if !q.visitor.onPacketHeader(header) {
		return true
	}
	q.currentFrameType = 0
	q.previousFrameType = 0
	processed := q.processIETFFrameData(&reader, header, decryptedLevel, q.visitor)
	q.currentFrameType = 0
	q.previousFrameType = 0
	if !processed {
		return false
	}
	q.visitor.onPacketComplete()
	return true
}

func (q *quicFramer) isIETFStatelessResetPacket(header *packetHeader) bool {
	return header.form == ietfShortHeaderPacket &&
		header.hasPossibleStatelessResetToken &&
		q.visitor.isValidStatelessResetToken(header.possibleStatelessResetToken[:])
}

func (q *quicFramer) raiseError(code QuicErrorCode) bool {
	q.errorCode = code
	if q.visitor != nil {
		q.visitor.onError(q)
	}
	return false
}
