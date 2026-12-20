// Copyright 2014 The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of the TLS methods in crypto/cipher/e_tls.cc and
// crypto/cipher/e_chacha20poly1305.cc in NaiveProxy v154.0.8037.49-5.

package aead

import (
	"crypto/aes"
	"crypto/sha1"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/chacha"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/tlscbc"
)

func initAESCBCHMACSHA1(key []byte, direction Direction) (Context, error) {
	return tlscbc.New(key, direction == Seal)
}

var aes128CBCSHA1TLS = Algorithm{keyLen: sha1.Size + 16, nonceLen: aes.BlockSize, initWithDirection: initAESCBCHMACSHA1}
var aes256CBCSHA1TLS = Algorithm{keyLen: sha1.Size + 32, nonceLen: aes.BlockSize, initWithDirection: initAESCBCHMACSHA1}

func AES128CBCSHA1TLS() *Algorithm { return &aes128CBCSHA1TLS }
func AES256CBCSHA1TLS() *Algorithm { return &aes256CBCSHA1TLS }

func initChaCha20Poly1305(key []byte) (Context, error) {
	c, err := chacha.NewPoly1305(key)
	if err != nil {
		return nil, err
	}
	return c, nil
}

var chaCha20Poly1305 = Algorithm{keyLen: 32, nonceLen: 12, init: initChaCha20Poly1305}

func ChaCha20Poly1305() *Algorithm { return &chaCha20Poly1305 }
