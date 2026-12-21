// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_framer.cc in NaiveProxy v154.0.8037.49-5.

package core

import "fmt"

func (q *quicFramer) installDecrypter(level encryptionLevel, decrypter *packetCrypter) {
	q.decrypter[level] = decrypter
}

func (q *quicFramer) removeDecrypter(level encryptionLevel) {
	q.decrypter[level] = nil
}

func (q *quicFramer) getOneRTTEncrypterConfidentialityLimit() uint64 {
	if q.encrypter[application] == nil {
		return 0
	}
	return q.encrypter[application].confidentialityLimit()
}

func (q *quicFramer) setKeyUpdateSupportForConnection(enabled bool) {
	q.supportKeyUpdateForConnection = enabled
}

func (q *quicFramer) discardPreviousOneRTTKeys() {
	q.previousDecrypter = nil
}

// The client forwards KeyUpdateReason only to diagnostics and metrics.
func (q *quicFramer) doKeyUpdate() bool {
	if q.nextDecrypter == nil {
		q.nextDecrypter = q.visitor.advanceKeysAndCreateCurrentOneRTTDecrypter()
	}
	nextEncrypter := q.visitor.createCurrentOneRTTEncrypter()
	if q.nextDecrypter == nil || nextEncrypter == nil {
		return false
	}

	q.keyUpdatePerformed = true
	q.currentKeyPhaseBit = !q.currentKeyPhaseBit
	q.currentKeyPhaseFirstReceivedPacketNumber = noPacketNumber
	q.previousDecrypter = q.decrypter[application]
	q.decrypter[application], q.nextDecrypter = q.nextDecrypter, nil
	q.encrypter[application] = nextEncrypter
	q.visitor.onKeyUpdate()
	return true
}

func (q *quicFramer) setEncrypter(level encryptionLevel, encrypter *packetCrypter) {
	q.encrypter[level] = encrypter
}

func (q *quicFramer) removeEncrypter(level encryptionLevel) {
	q.encrypter[level] = nil
}

// A nil result without an error indicates authentication failure.
// A successfully authenticated empty payload still goes to the frame parser.
func (q *quicFramer) decryptPayload(encrypted, associatedData []byte, header *packetHeader,
	decryptedBuffer []byte, decryptedLevel *encryptionLevel) ([]byte, error) {
	var keyPhaseParsed, keyPhase, attemptKeyUpdate bool
	if header.form == googleQuicQ043Packet {
		return nil, nil
	}
	level := header.getEncryptionLevel()
	if !encryptionLevelIsValid(level) {
		return nil, nil
	}
	decrypter := q.decrypter[level]
	if decrypter == nil {
		return nil, nil
	}

	if q.supportKeyUpdateForConnection && header.form == ietfShortHeaderPacket {
		keyPhase = header.typeByte&flagKeyPhaseBit != 0
		keyPhaseParsed = true
		if keyPhase != q.currentKeyPhaseBit {
			if (q.currentKeyPhaseFirstReceivedPacketNumber != noPacketNumber && header.packetNumber > q.currentKeyPhaseFirstReceivedPacketNumber) ||
				(q.currentKeyPhaseFirstReceivedPacketNumber == noPacketNumber && !q.keyUpdatePerformed) {
				if q.nextDecrypter == nil {
					q.nextDecrypter = q.visitor.advanceKeysAndCreateCurrentOneRTTDecrypter()
					if q.nextDecrypter == nil {
						return nil, q.visitor.err
					}
				}
				attemptKeyUpdate = true
				q.potentialPeerKeyUpdateAttemptCount++
				decrypter = q.nextDecrypter
			} else {
				if q.previousDecrypter != nil {
					decrypter = q.previousDecrypter
				} else {
					return nil, nil
				}
			}
		}
	}

	decrypted, success := decrypter.decryptPacket(header.packetNumber, associatedData, encrypted, decryptedBuffer)
	if success {
		q.visitor.onDecryptedPacket(level)
		if level == earlyData && q.currentKeyPhaseFirstReceivedPacketNumber != noPacketNumber &&
			header.packetNumber > q.currentKeyPhaseFirstReceivedPacketNumber {
			q.detailedError = fmt.Sprintf("Decrypted a 0-RTT packet with a packet number %d which is higher than a 1-RTT packet number %d", header.packetNumber, q.currentKeyPhaseFirstReceivedPacketNumber)
			return nil, q.raiseError(qInvalid0RTTPacketNumberOutOfOrder)
		}
		*decryptedLevel = level
		q.potentialPeerKeyUpdateAttemptCount = 0
		if attemptKeyUpdate {
			if !q.doKeyUpdate() {
				q.detailedError = "Key update failed due to internal error"
				return nil, q.raiseError(qInternalError)
			}
		}
		if keyPhaseParsed && q.currentKeyPhaseFirstReceivedPacketNumber == noPacketNumber && keyPhase == q.currentKeyPhaseBit {
			q.currentKeyPhaseFirstReceivedPacketNumber = header.packetNumber
			q.visitor.onDecryptedFirstPacketInKeyPhase()
		}
	}
	if !success {
		return nil, nil
	}
	if len(decrypted) == 0 {
		return decryptedBuffer[:0], nil
	}
	return decrypted, nil
}
