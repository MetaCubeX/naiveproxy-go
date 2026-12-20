// Copyright 2001-2016 The OpenSSL Project Authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/cipher/e_aes.cc.inc in NaiveProxy v154.0.8037.49-5.

package aead

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"math"
)

const gcmNonceLength = 12

func initAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func initAESGCMContext(key []byte) (Context, error) {
	c, err := initAESGCM(key)
	if err != nil {
		return nil, err
	}
	return primitive{c}, nil
}

var aes128GCM = Algorithm{keyLen: 16, nonceLen: gcmNonceLength, init: initAESGCMContext}
var aes256GCM = Algorithm{keyLen: 32, nonceLen: gcmNonceLength, init: initAESGCMContext}

func AES128GCM() *Algorithm { return &aes128GCM }
func AES256GCM() *Algorithm { return &aes256GCM }

type aesGCMTLS12 struct {
	primitive
	minNextNonce uint64
}

func initAESGCMTLS12(key []byte) (Context, error) {
	ctx := new(aesGCMTLS12)
	c, err := initAESGCM(key)
	if err != nil {
		return nil, err
	}
	ctx.AEAD = c
	return ctx, nil
}

func (ctx *aesGCMTLS12) SealInto(out, nonce, in, ad []byte) (int, error) {
	if len(nonce) != gcmNonceLength {
		return 0, errors.New("TLS 1.2 AES-GCM: unsupported nonce size")
	}
	counter := binary.BigEndian.Uint64(nonce[len(nonce)-8:])
	if counter == math.MaxUint64 || counter < ctx.minNextNonce {
		return 0, errors.New("TLS 1.2 AES-GCM: invalid nonce")
	}
	ctx.minNextNonce = counter + 1
	return ctx.primitive.SealInto(out, nonce, in, ad)
}

var aes128GCMTLS12 = Algorithm{keyLen: 16, nonceLen: gcmNonceLength, init: initAESGCMTLS12}
var aes256GCMTLS12 = Algorithm{keyLen: 32, nonceLen: gcmNonceLength, init: initAESGCMTLS12}

type aesGCMTLS13 struct {
	primitive
	minNextNonce uint64
	mask         uint64
}

func initAESGCMTLS13(key []byte) (Context, error) {
	ctx := new(aesGCMTLS13)
	c, err := initAESGCM(key)
	if err != nil {
		return nil, err
	}
	ctx.AEAD = c
	return ctx, nil
}

func (ctx *aesGCMTLS13) SealInto(out, nonce, in, ad []byte) (int, error) {
	if len(nonce) != gcmNonceLength {
		return 0, errors.New("TLS 1.3 AES-GCM: unsupported nonce size")
	}
	counter := binary.BigEndian.Uint64(nonce[len(nonce)-8:])
	if ctx.minNextNonce == 0 {
		// TLS 1.3 starts at sequence number zero, so this is the mask.
		ctx.mask = counter
		ctx.minNextNonce = 1
	} else {
		counter ^= ctx.mask
		if counter == math.MaxUint64 || counter < ctx.minNextNonce {
			return 0, errors.New("TLS 1.3 AES-GCM: invalid nonce")
		}
		ctx.minNextNonce = counter + 1
	}
	return ctx.primitive.SealInto(out, nonce, in, ad)
}

var aes128GCMTLS13 = Algorithm{keyLen: 16, nonceLen: gcmNonceLength, init: initAESGCMTLS13}
var aes256GCMTLS13 = Algorithm{keyLen: 32, nonceLen: gcmNonceLength, init: initAESGCMTLS13}

func AES128GCMTLS12() *Algorithm { return &aes128GCMTLS12 }
func AES256GCMTLS12() *Algorithm { return &aes256GCMTLS12 }
func AES128GCMTLS13() *Algorithm { return &aes128GCMTLS13 }
func AES256GCMTLS13() *Algorithm { return &aes256GCMTLS13 }
