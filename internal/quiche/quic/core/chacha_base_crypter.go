// Copyright (c) 2013 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/crypto/chacha_base_{encrypter,decrypter}.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"encoding/binary"
	"errors"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/chacha"
)

type chaChaBaseCrypter struct {
	pneKey [32]byte
}

func (c *chaChaBaseCrypter) getKeySize() int { return len(c.pneKey) }

func (c *chaChaBaseCrypter) setHeaderProtectionKey(key []byte) error {
	if len(key) != c.getKeySize() {
		return errors.New("quic: invalid key size for header protection")
	}
	copy(c.pneKey[:], key)
	return nil
}

func (c *chaChaBaseCrypter) generateHeaderProtectionMask(sample []byte) (out [16]byte, ok bool) {
	if len(sample) != 16 {
		return out, false
	}
	nonce := sample[4:]
	counter := binary.LittleEndian.Uint32(sample[:4])
	var zeroes [5]byte
	chacha.ChaCha20(out[:len(zeroes)], zeroes[:], c.pneKey[:], nonce, counter)
	return out, true
}

// crypto/chacha20_poly1305_tls_{encrypter,decrypter}.cc
func (c *chaChaBaseCrypter) confidentialityLimit() uint64 { return ^uint64(0) }
func (c *chaChaBaseCrypter) integrityLimit() uint64       { return 68719476736 }
