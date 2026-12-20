// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/crypto/crypto_utils.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"hash"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/hkdf"
)

func hkdfExpandLabel(prf func() hash.Hash, secret []byte, label string, length int) []byte {
	const prefix = "tls13 "
	const maxLabelLength = 10
	var buf [2 + 1 + len(prefix) + maxLabelLength + 1]byte
	w := newWriter(buf[:])
	if !w.WriteUInt16(uint16(length)) || !w.WriteUInt8(uint8(len(prefix)+len(label))) ||
		!w.WriteBytes([]byte(prefix)) || !w.WriteBytes([]byte(label)) || !w.WriteUInt8(0) {
		return nil
	}
	return hkdf.Expand(prf, secret, w.Data(), length)
}

func getLabelForVersion(predicate string) string {
	// net/quic/quic_context.h selects the RFC v1 label prefix.
	const maxVersionLabelLength = 10
	var buf [maxVersionLabelLength]byte
	w := newWriter(buf[:])
	w.WriteBytes([]byte("quic "))
	w.WriteBytes([]byte(predicate))
	return string(w.Data())
}

func (c *packetCrypter) initializeCrypterSecrets(ppSecret []byte) error {
	if err := c.setKeyAndIV(ppSecret); err != nil {
		return err
	}
	headerProtectionKey := c.generateHeaderProtectionKey(ppSecret)
	return c.setHeaderProtectionKey(headerProtectionKey)
}

func (c *packetCrypter) setKeyAndIV(ppSecret []byte) error {
	// Enforce the length guaranteed by BoringSSL's traffic secret callback.
	if len(ppSecret) != c.hash().Size() {
		return errors.New("quic: invalid traffic secret length")
	}
	versionLabel := getLabelForVersion("key")
	key := hkdfExpandLabel(c.hash, ppSecret, versionLabel, c.getKeySize())
	versionLabel = getLabelForVersion("iv")
	iv := hkdfExpandLabel(c.hash, ppSecret, versionLabel, len(c.iv))
	if err := c.setKey(key); err != nil {
		return err
	}
	if !c.setIV(iv) {
		return errors.New("quic: invalid IV size")
	}
	return nil
}

func (c *packetCrypter) generateHeaderProtectionKey(ppSecret []byte) []byte {
	versionLabel := getLabelForVersion("hp")
	return hkdfExpandLabel(c.hash, ppSecret, versionLabel, c.getKeySize())
}

func (c *packetCrypter) generateNextKeyPhaseSecret(currentSecret []byte) []byte {
	versionLabel := getLabelForVersion("ku")
	return hkdfExpandLabel(c.hash, currentSecret, versionLabel, len(currentSecret))
}

// InitialSaltForVersion and RetryIntegrityKeysForVersion have one
// reachable entry under net::SupportedQuicVersionForProxying().
var rfcV1InitialSalt = [20]byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

var rfcV1RetryIntegrityKey = [16]byte{
	0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
	0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
}

var rfcV1RetryIntegrityNonce = [12]byte{
	0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
}

// PopulateInitialObfuscators derives client encryption and server
// decryption material independently from the destination connection ID.
func populateInitialObfuscators(cid connectionID, encrypter, decrypter *packetCrypter) error {
	prf := sha256.New
	salt := rfcV1InitialSalt[:]
	handshakeSecret := hkdf.Extract(prf, []byte(cid), salt)
	const encryptionLabel = "client in"
	const decryptionLabel = "server in"
	if encrypter != nil {
		encryptionSecret := hkdfExpandLabel(prf, handshakeSecret, encryptionLabel, sha256.Size)
		if err := encrypter.initializeCrypterSecrets(encryptionSecret); err != nil {
			return err
		}
	}
	if decrypter != nil {
		decryptionSecret := hkdfExpandLabel(prf, handshakeSecret, decryptionLabel, sha256.Size)
		if err := decrypter.initializeCrypterSecrets(decryptionSecret); err != nil {
			return err
		}
	}
	return nil
}

func createInitialObfuscators(cid connectionID) (*packetCrypter, *packetCrypter, error) {
	encrypter, err := createFromCipherSuite(tlsAES128GCMSHA256)
	if err != nil {
		return nil, nil, err
	}
	decrypter, err := createFromCipherSuite(tlsAES128GCMSHA256)
	if err != nil {
		return nil, nil, err
	}
	if err = populateInitialObfuscators(cid, encrypter, decrypter); err != nil {
		return nil, nil, err
	}
	return encrypter, decrypter, nil
}

func validateRetryIntegrityTag(original connectionID, retryWithoutTag, tag []byte) bool {
	var computed [retryIntegrityTagLength]byte
	if len(tag) != len(computed) {
		return false
	}
	var pseudoPacket [maxIncomingPacketSize + 256]byte
	w := newWriter(pseudoPacket[:])
	if !w.writeLengthPrefixedConnectionID(original) {
		return false
	}
	if !w.WriteBytes(retryWithoutTag) {
		return false
	}
	key, nonce := rfcV1RetryIntegrityKey[:], rfcV1RetryIntegrityNonce[:]
	crypter, err := createFromCipherSuite(tlsAES128GCMSHA256)
	if err != nil {
		return false
	}
	if crypter.setKey(key) != nil {
		return false
	}
	associatedData := w.Data()
	if !crypter.encrypt(nonce, associatedData, nil, computed[:]) {
		return false
	}
	if subtle.ConstantTimeCompare(computed[:], tag) != 1 {
		return false
	}
	return true
}

func validateChosenVersion(versionInformationChosenVersion uint32, sessionVersion parsedQuicVersion) error {
	if versionInformationChosenVersion != createQuicVersionLabel(sessionVersion) {
		return fmt.Errorf("Detected version mismatch: version_information contained %s instead of %s",
			quicVersionLabelToString(versionInformationChosenVersion), parsedQuicVersionToString(sessionVersion))
	}
	return nil
}

func validateServerVersions(versionInformationOtherVersions []uint32, sessionVersion parsedQuicVersion, clientOriginalSupportedVersions []parsedQuicVersion) error {
	if len(clientOriginalSupportedVersions) == 0 {
		return nil
	}
	parsedOtherVersions := parseQuicVersionLabelVector(versionInformationOtherVersions)
	expectedVersion := versionUnsupported
	for _, clientVersion := range clientOriginalSupportedVersions {
		for _, parsedVersion := range parsedOtherVersions {
			if parsedVersion == clientVersion {
				expectedVersion = clientVersion
				break
			}
		}
		if expectedVersion != versionUnsupported {
			break
		}
	}
	if expectedVersion != sessionVersion {
		return fmt.Errorf("Downgrade attack detected: used %s but ServerVersions(%d)[%s] ClientOriginalVersions(%d)[%s]",
			parsedQuicVersionToString(sessionVersion), len(versionInformationOtherVersions), quicVersionLabelVectorToString(versionInformationOtherVersions, ",", 30),
			len(clientOriginalSupportedVersions), parsedQuicVersionVectorToString(clientOriginalSupportedVersions, ",", 30))
	}
	return nil
}
