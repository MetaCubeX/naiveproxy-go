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
	"runtime"
)

const gcmNonceLength = 12

func initAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Go's AES-GCM primitive needs contiguous plaintext and ciphertext.
// SealInto and SealScatter provide adjacent output vectors and tag.
type aesGCMContext struct{ cipher.AEAD }

func initAESGCMContext(key []byte) (Context, error) {
	c, err := initAESGCM(key)
	if err != nil {
		return nil, err
	}
	return aesGCMContext{c}, nil
}

func (p aesGCMContext) sealV(v, extra ioVec, outTag, nonce, ad []byte) (int, error) {
	if len(outTag) < p.Overhead() {
		return 0, errors.New("AEAD: output too small")
	}
	if len(nonce) != p.NonceSize() {
		return 0, errors.New("AEAD: invalid nonce size")
	}
	v = v.contiguous(extra)
	sealed := p.Seal(v.out[:0], nonce, v.in, ad)
	return len(sealed) - len(v.in), nil
}

// OpenInto splits the tag from a single contiguous ciphertext.
func (p aesGCMContext) openVDetached(v ioVec, nonce, inTag, ad []byte) bool {
	if len(nonce) != p.NonceSize() || len(inTag) != p.Overhead() {
		return false
	}
	_, err := p.Open(v.out[:0], nonce, v.in[:len(v.in)+len(inTag)], ad)
	return err == nil
}

var aes128GCM = Algorithm{keyLen: 16, nonceLen: gcmNonceLength, overhead: 16, init: initAESGCMContext}
var aes256GCM = Algorithm{keyLen: 32, nonceLen: gcmNonceLength, overhead: 16, init: initAESGCMContext}

func AES128GCM() *Algorithm { return &aes128GCM }
func AES256GCM() *Algorithm { return &aes256GCM }

type aesGCMTLS12 struct {
	aesGCMContext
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

func (ctx *aesGCMTLS12) sealV(v, extra ioVec, outTag, nonce, ad []byte) (int, error) {
	if len(nonce) != gcmNonceLength {
		return 0, errors.New("TLS 1.2 AES-GCM: unsupported nonce size")
	}
	counter := binary.BigEndian.Uint64(nonce[len(nonce)-8:])
	if counter == math.MaxUint64 || counter < ctx.minNextNonce {
		return 0, errors.New("TLS 1.2 AES-GCM: invalid nonce")
	}
	ctx.minNextNonce = counter + 1
	return ctx.aesGCMContext.sealV(v, extra, outTag, nonce, ad)
}

var aes128GCMTLS12 = Algorithm{keyLen: 16, nonceLen: gcmNonceLength, overhead: 16, init: initAESGCMTLS12}
var aes256GCMTLS12 = Algorithm{keyLen: 32, nonceLen: gcmNonceLength, overhead: 16, init: initAESGCMTLS12}

func AES128GCMTLS12() *Algorithm { return &aes128GCMTLS12 }
func AES256GCMTLS12() *Algorithm { return &aes256GCMTLS12 }

type aesGCMTLS13 struct {
	aesGCMContext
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

func (ctx *aesGCMTLS13) sealV(v, extra ioVec, outTag, nonce, ad []byte) (int, error) {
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
	return ctx.aesGCMContext.sealV(v, extra, outTag, nonce, ad)
}

var aes128GCMTLS13 = Algorithm{keyLen: 16, nonceLen: gcmNonceLength, overhead: 16, init: initAESGCMTLS13}
var aes256GCMTLS13 = Algorithm{keyLen: 32, nonceLen: gcmNonceLength, overhead: 16, init: initAESGCMTLS13}

func AES128GCMTLS13() *Algorithm { return &aes128GCMTLS13 }
func AES256GCMTLS13() *Algorithm { return &aes256GCMTLS13 }

// EVP_has_aes_hardware in e_aes.cc.inc only tests x86 (AES-NI, PCLMUL,
// SSSE3) and ARM (AES, PMULL). Go 1.20 has no portable CPU feature API.
// Assume those features on the four corresponding assembly targets. The
// NoAESHardware override selects the software ordering and ECH AEAD preference.
func HasAESHardware() bool {
	switch runtime.GOARCH {
	case "386", "amd64", "arm", "arm64":
		return true
	default:
		return false
	}
}
