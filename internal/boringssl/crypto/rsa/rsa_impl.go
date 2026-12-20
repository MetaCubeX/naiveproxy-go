// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/fipsmodule/rsa/rsa_impl.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752.

package rsa

import (
	"math/big"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bn"
)

// Limits from include/openssl/rsa.h and crypto/fipsmodule/rsa/internal.h.
const (
	minModulusBits  = 512
	maxModulusBits  = 16384
	maxExponentBits = 33
)

func checkPublicKey(key *PublicKey) bool {
	if key.N == nil {
		return false
	}
	nBits := key.N.BitLen()
	if nBits > maxModulusBits {
		return false
	}
	if nBits < minModulusBits {
		return false
	}
	if key.N.Bit(0) == 0 || key.N.Sign() < 0 {
		return false
	}
	if key.E != nil {
		eBits := key.E.BitLen()
		if eBits < 2 || key.E.Sign() < 0 || key.E.Bit(0) == 0 {
			return false
		}
		if eBits > maxExponentBits {
			return false
		}
	} else {
		return false
	}
	return true
}

// RSA_check_key in fipsmodule/rsa/rsa.cc.inc returns here for public keys.
func CheckKey(key *PublicKey) bool { return checkPublicKey(key) }

type Padding int

const (
	PKCS1Padding     Padding = 1
	NoPadding        Padding = 3
	PKCS1OAEPPadding Padding = 4
	PKCS1PSSPadding  Padding = 6
)

func verifyRawNoSelfTest(key *PublicKey, outLen *int, out, in []byte, padding Padding) bool {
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
	if len(in) != rsaSize {
		return false
	}
	var buf []byte
	if padding == NoPadding {
		buf = out[:rsaSize]
	} else {
		buf = make([]byte, rsaSize)
	}
	f := new(big.Int).SetBytes(in)
	if f.Cmp(key.N) >= 0 {
		return false
	}
	result := new(big.Int).Exp(f, key.E, key.N)
	if !bn.ToBinPadded(buf, result) {
		return false
	}
	switch padding {
	case PKCS1Padding:
		return paddingCheckPKCS1Type1(out[:rsaSize], outLen, buf)
	case NoPadding:
		*outLen = rsaSize
		return true
	default:
		return false
	}
}

func VerifyRaw(key *PublicKey, outLen *int, out, in []byte, padding Padding) bool {
	return verifyRawNoSelfTest(key, outLen, out, in, padding)
}
