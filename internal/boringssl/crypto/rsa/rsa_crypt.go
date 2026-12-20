// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/rsa/rsa_crypt.cc in NaiveProxy v154.0.8037.49-5.

package rsa

import (
	"crypto/rand"
	"math/big"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bn"
)

const pkcs1PaddingSize = 11

func randNonzero(out []byte) bool {
	if _, err := rand.Read(out); err != nil {
		return false
	}
	for i := range out {
		for out[i] == 0 {
			if _, err := rand.Read(out[i : i+1]); err != nil {
				return false
			}
		}
	}
	return true
}

func paddingAddPKCS1Type2(to, from []byte) bool {
	if len(to) < pkcs1PaddingSize {
		return false
	}
	if len(from) > len(to)-pkcs1PaddingSize {
		return false
	}
	to[0] = 0
	to[1] = 2
	paddingLen := len(to) - 3 - len(from)
	if !randNonzero(to[2 : 2+paddingLen]) {
		return false
	}
	to[2+paddingLen] = 0
	copy(to[len(to)-len(from):], from)
	return true
}

// EncryptPKCS1 is the RSA_PKCS1_PADDING branch used by TLS 1.2 RSA key exchange.
func EncryptPKCS1(key *PublicKey, outLen *int, out, in []byte) bool {
	if key.N == nil || key.E == nil {
		return false
	}
	if !checkPublicKey(key) {
		return false
	}
	rsaSize := key.Size()
	if len(out) < rsaSize {
		return false
	}
	buf := make([]byte, rsaSize)
	if !paddingAddPKCS1Type2(buf, in) {
		return false
	}
	f := new(big.Int).SetBytes(buf)
	if f.Cmp(key.N) >= 0 {
		return false
	}
	result := new(big.Int).Exp(f, key.E, key.N)
	if !bn.ToBinPadded(out[:rsaSize], result) {
		return false
	}
	*outLen = rsaSize
	return true
}
