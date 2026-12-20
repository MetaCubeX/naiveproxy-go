// Copyright (c) 2013 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/crypto/aes_base_{encrypter,decrypter}.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

type aesBaseCrypter struct {
	keySize int
	pneKey  cipher.Block
}

func (c *aesBaseCrypter) getKeySize() int { return c.keySize }

func (c *aesBaseCrypter) setHeaderProtectionKey(key []byte) error {
	if len(key) != c.getKeySize() {
		return errors.New("quic: invalid key size for header protection")
	}
	var err error
	c.pneKey, err = aes.NewCipher(key)
	return err
}

func (c *aesBaseCrypter) generateHeaderProtectionMask(sample []byte) (out [16]byte, ok bool) {
	if len(sample) != aes.BlockSize || c.pneKey == nil {
		return out, false
	}
	c.pneKey.Encrypt(out[:], sample)
	return out, true
}

// QUICHE bounds incoming and outgoing packet sizes to 2048 bytes.
func (c *aesBaseCrypter) confidentialityLimit() uint64 { return 268435456 }
func (c *aesBaseCrypter) integrityLimit() uint64       { return 144115188075855872 }
