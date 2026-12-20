// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/crypto/aead_base_{encrypter,decrypter}.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"hash"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/chacha"
)

const (
	tlsAES128GCMSHA256        = 0x1301
	tlsAES256GCMSHA384        = 0x1302
	tlsChaCha20Poly1305SHA256 = 0x1303
	authTagSize               = 16
)

// QuicCrypter and the cipher-specific methods of QuicEncrypter and
// QuicDecrypter. Each direction owns its own keys and context.
type headerProtector interface {
	getKeySize() int
	setHeaderProtectionKey([]byte) error
	generateHeaderProtectionMask([]byte) ([16]byte, bool)
	confidentialityLimit() uint64
	integrityLimit() uint64
}

type packetCrypter struct {
	headerProtector
	suite uint16
	hash  func() hash.Hash
	iv    [12]byte
	aead  cipher.AEAD
}

// crypto/quic_{encrypter,decrypter}.cc::CreateFromCipherSuite. Both
// directions use IETF nonces, a 16-byte tag and matching TLS 1.3 PRFs.
func createFromCipherSuite(suite uint16) (*packetCrypter, error) {
	switch suite {
	case tlsAES128GCMSHA256:
		return &packetCrypter{suite: suite, hash: sha256.New, headerProtector: &aesBaseCrypter{keySize: 16}}, nil
	case tlsAES256GCMSHA384:
		return &packetCrypter{suite: suite, hash: sha512.New384, headerProtector: &aesBaseCrypter{keySize: 32}}, nil
	case tlsChaCha20Poly1305SHA256:
		return &packetCrypter{suite: suite, hash: sha256.New, headerProtector: new(chaChaBaseCrypter)}, nil
	default:
		return nil, errors.New("quic: unsupported cipher suite")
	}
}

func (c *packetCrypter) setKey(key []byte) error {
	if len(key) != c.getKeySize() {
		return errors.New("quic: invalid key size")
	}
	// As in EVP_AEAD_CTX_cleanup, release the previous context before init.
	c.aead = nil
	var err error
	if c.suite == tlsChaCha20Poly1305SHA256 {
		c.aead, err = chacha.NewPoly1305(key)
	} else {
		block, e := aes.NewCipher(key)
		if e != nil {
			return e
		}
		c.aead, err = cipher.NewGCM(block)
	}
	return err
}

func (c *packetCrypter) setIV(iv []byte) bool {
	if len(iv) != len(c.iv) {
		return false
	}
	copy(c.iv[:], iv)
	return true
}

// Shared by AeadBaseEncrypter::EncryptPacket and AeadBaseDecrypter::DecryptPacket.
// The proxy always takes the IETF nonce construction branch.
func (c *packetCrypter) nonce(packetNumber uint64) [12]byte {
	nonce := c.iv
	const packetNumberSize = 8
	prefixLen := len(nonce) - packetNumberSize
	for i := 0; i < packetNumberSize; i++ {
		nonce[prefixLen+i] ^= byte(packetNumber >> ((packetNumberSize - i - 1) * 8))
	}
	return nonce
}

// Encrypt also serves the Retry pseudo-packet, which has an explicit
// nonce and authenticated data but no plaintext.
func (c *packetCrypter) encrypt(nonce, associatedData, plaintext, output []byte) bool {
	if c.aead == nil || len(nonce) != len(c.iv) || len(output) < c.ciphertextSize(len(plaintext)) {
		return false
	}
	c.aead.Seal(output[:0], nonce, plaintext, associatedData)
	return true
}

func (c *packetCrypter) encryptPacket(packetNumber uint64, associatedData, plaintext, output []byte) ([]byte, bool) {
	ciphertextSize := c.ciphertextSize(len(plaintext))
	if len(output) < ciphertextSize {
		return nil, false
	}
	nonce := c.nonce(packetNumber)
	if !c.encrypt(nonce[:], associatedData, plaintext, output) {
		return nil, false
	}
	return output[:ciphertextSize], true
}

func (c *packetCrypter) decryptPacket(packetNumber uint64, associatedData, ciphertext, output []byte) ([]byte, bool) {
	if len(ciphertext) < authTagSize {
		return nil, false
	}
	// IETF QUIC installs final keys only. Bound the AEAD output just as
	// EVP_AEAD_CTX_open does, since cipher.AEAD may allocate on short buffers.
	nonce := c.nonce(packetNumber)
	if c.aead == nil || len(output) < len(ciphertext)-authTagSize {
		return nil, false
	}
	data, err := c.aead.Open(output[:0], nonce[:], ciphertext, associatedData)
	if err != nil {
		return nil, false
	}
	return data, true
}

func (c *packetCrypter) maxPlaintextSize(ciphertextSize int) int {
	if ciphertextSize < authTagSize {
		return 0
	}
	return ciphertextSize - authTagSize
}

func (c *packetCrypter) ciphertextSize(plaintextSize int) int { return plaintextSize + authTagSize }

// The decrypter consumes exactly one sample from the packet reader.
func (c *packetCrypter) readHeaderProtectionMask(sampleReader *dataReader) (mask [16]byte, ok bool) {
	var sample []byte
	if !sampleReader.ReadStringPiece(&sample, hpSampleLen) {
		return mask, false
	}
	return c.generateHeaderProtectionMask(sample)
}
