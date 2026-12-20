// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/t1_enc.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/aead"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/hkdf"
)

func (c *connection) getKeyBlockLengths(suite *cipherSuite) (macSecretLen, keyLen, ivLen int, err error) {
	algorithm, macSecretLen, ivLen := suite.getEVPAEAD(c.version)
	if algorithm == nil {
		return 0, 0, 0, SSL_R_CIPHER_OR_HASH_UNAVAILABLE
	}
	keyLen = algorithm.KeyLength()
	if macSecretLen > 0 {
		if keyLen < macSecretLen+ivLen {
			return 0, 0, 0, ERR_R_INTERNAL_ERROR
		}
		keyLen -= macSecretLen + ivLen
	}
	return macSecretLen, keyLen, ivLen, nil
}

func (c *connection) generateKeyBlock(session *Session, n int) []byte {
	return hkdf.TLS1PRF(session.digest().HashFunc(), session.secret, "key expansion", c.serverRandom[:], c.clientRandom[:], n)
}

func (c *connection) configureAEAD(direction aead.Direction, keyBlockCache *[]byte, session *Session) error {
	macSecretLen, keyLen, ivLen, err := c.getKeyBlockLengths(session.suite)
	if err != nil {
		return err
	}

	keyBlockSize := 2 * (macSecretLen + keyLen + ivLen)
	if len(*keyBlockCache) == 0 {
		*keyBlockCache = c.generateKeyBlock(session, keyBlockSize)
	}
	if len(*keyBlockCache) != keyBlockSize {
		return ERR_R_INTERNAL_ERROR
	}

	keyBlock := *keyBlockCache
	var macSecret, key, iv []byte
	if direction == aead.Seal {
		macSecret = keyBlock[:macSecretLen]
		key = keyBlock[2*macSecretLen : 2*macSecretLen+keyLen]
		iv = keyBlock[2*macSecretLen+2*keyLen : 2*macSecretLen+2*keyLen+ivLen]
	} else {
		macSecret = keyBlock[macSecretLen : 2*macSecretLen]
		key = keyBlock[2*macSecretLen+keyLen : 2*macSecretLen+2*keyLen]
		iv = keyBlock[2*macSecretLen+2*keyLen+ivLen:]
	}

	aeadCtx, err := createAEAD(direction, c.version, session.suite, key, macSecret, iv)
	if err != nil {
		return err
	}

	if direction == aead.Open {
		return c.setReadState(EncryptionApplication, aeadCtx, nil)
	}
	return c.setWriteState(EncryptionApplication, aeadCtx, nil)
}

func (h *handshake) changeCipherState(direction aead.Direction) error {
	return h.ssl.configureAEAD(direction, &h.keyBlock, h.session())
}

func (h *handshake) generateMasterSecret(premaster []byte) []byte {
	if h.extendedMasterSecret {
		hash := h.transcript.getHash()
		if hash == nil {
			return nil
		}
		return hkdf.TLS1PRF(h.transcript.digest().HashFunc(), premaster, "extended master secret", hash, nil, 48)
	}
	return hkdf.TLS1PRF(h.transcript.digest().HashFunc(), premaster, "master secret", h.ssl.clientRandom[:], h.ssl.serverRandom[:], 48)
}
