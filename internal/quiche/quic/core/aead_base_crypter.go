// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/crypto/aead_base_{encrypter,decrypter}.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"errors"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/aead"
)

const authTagSize = 16

// QuicCrypter and the cipher-specific methods of QuicEncrypter and
// QuicDecrypter. Each direction owns its own keys and context.
type headerProtector interface {
	getKeySize() int
	setHeaderProtectionKey([]byte) error
	generateHeaderProtectionMask([]byte) ([16]byte, bool)
	confidentialityLimit() uint64
	integrityLimit() uint64
}

type quicCrypter struct {
	headerProtector
	iv        [12]byte
	algorithm *aead.Algorithm
	aead      aead.Context
}

func (c *quicCrypter) setKey(key []byte) error {
	if len(key) != c.getKeySize() {
		return errors.New("quic: invalid key size")
	}
	// As in EVP_AEAD_CTX_cleanup, release the previous context before init.
	var err error
	c.aead, err = c.algorithm.Init(key)
	return err
}

func (c *quicCrypter) setIV(iv []byte) bool {
	if len(iv) != len(c.iv) {
		return false
	}
	copy(c.iv[:], iv)
	return true
}

// Encrypt also serves the Retry pseudo-packet, which has an explicit
// nonce and authenticated data but no plaintext.
func (c *quicCrypter) encrypt(nonce, associatedData, plaintext, output []byte) bool {
	if c.aead == nil || len(nonce) != len(c.iv) || len(output) < c.ciphertextSize(len(plaintext)) {
		return false
	}
	_, err := aead.SealInto(c.aead, output, nonce, plaintext, associatedData)
	return err == nil
}

func (c *quicCrypter) encryptPacket(packetNumber uint64, associatedData, plaintext, output []byte) ([]byte, bool) {
	ciphertextSize := c.ciphertextSize(len(plaintext))
	if len(output) < ciphertextSize {
		return nil, false
	}
	// IETF nonce construction.
	nonceBuffer := c.iv
	const packetNumberSize = 8
	prefixLen := len(nonceBuffer) - packetNumberSize
	for i := 0; i < packetNumberSize; i++ {
		nonceBuffer[prefixLen+i] ^= byte(packetNumber >> ((packetNumberSize - i - 1) * 8))
	}
	if !c.encrypt(nonceBuffer[:], associatedData, plaintext, output) {
		return nil, false
	}
	return output[:ciphertextSize], true
}

func (c *quicCrypter) decryptPacket(packetNumber uint64, associatedData, ciphertext, output []byte) ([]byte, bool) {
	if len(ciphertext) < authTagSize {
		return nil, false
	}
	// IETF QUIC installs final keys only.
	nonce := c.iv
	const packetNumberSize = 8
	prefixLen := len(nonce) - packetNumberSize
	for i := 0; i < packetNumberSize; i++ {
		nonce[prefixLen+i] ^= byte(packetNumber >> ((packetNumberSize - i - 1) * 8))
	}
	// EVP_AEAD_CTX_open rejects a short output buffer.
	if c.aead == nil || len(output) < len(ciphertext)-authTagSize {
		return nil, false
	}
	data, err := aead.OpenInto(c.aead, output, nonce[:], ciphertext, associatedData)
	if err != nil {
		return nil, false
	}
	return data, true
}

func (c *quicCrypter) maxPlaintextSize(ciphertextSize int) int {
	return ciphertextSize - min(ciphertextSize, authTagSize)
}

func (c *quicCrypter) ciphertextSize(plaintextSize int) int { return plaintextSize + authTagSize }

// The decrypter consumes exactly one sample from the packet reader.
func (c *quicCrypter) readHeaderProtectionMask(sampleReader *dataReader) (mask [16]byte, ok bool) {
	var sample []byte
	if !sampleReader.ReadStringPiece(&sample, hpSampleLen) {
		return mask, false
	}
	return c.generateHeaderProtectionMask(sample)
}
