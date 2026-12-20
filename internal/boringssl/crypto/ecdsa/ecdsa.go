// Copyright 2002-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/fipsmodule/ecdsa/ecdsa.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752.

// Package ecdsa parses and verifies ECDSA signatures.
package ecdsa

import (
	"math/big"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bn"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/ec"
)

const maxFixedLen = 2 * ec.MaxBytes

func digestToScalar(group *ec.Group, digest []byte) *big.Int {
	order := group.Curve.Params().N
	numBits := order.BitLen()
	numBytes := (numBits + 7) / 8
	if len(digest) > numBytes {
		digest = digest[:numBytes]
	}
	out := new(big.Int).SetBytes(digest)
	if 8*len(digest) > numBits {
		out.Rsh(out, uint(8-(numBits&7)))
	}
	if out.Cmp(order) >= 0 {
		out.Sub(out, order)
	}
	return out
}

// Only public data reaches this function. Scalar arithmetic uses big.Int,
// and the two point multiplications use the named-curve primitives.
func verifyFixedNoSelfTest(digest, sig []byte, key *ec.PublicKey) bool {
	group := key.Group
	if group == nil || key.X == nil || key.Y == nil || sig == nil {
		return false
	}
	order := group.Curve.Params().N
	scalarLen := bn.NumBytes(order)
	var r, s, u1, u2 big.Int
	if len(sig) != 2*scalarLen ||
		!ec.ScalarFromBytes(group, &r, sig[:scalarLen]) || r.Sign() == 0 ||
		!ec.ScalarFromBytes(group, &s, sig[scalarLen:]) || s.Sign() == 0 {
		return false
	}
	sInv := new(big.Int).ModInverse(&s, order)
	if sInv == nil {
		return false
	}
	m := digestToScalar(group, digest)
	u1.Mul(m, sInv).Mod(&u1, order)
	u2.Mul(&r, sInv).Mod(&u2, order)

	x, y := ec.PointMulScalarPublic(group, &u1, key, &u2)
	if x == nil || y == nil {
		return false
	}
	if !ec.CmpXCoordinate(group, x, y, &r) {
		return false
	}
	return true
}

func VerifyFixed(digest, sig []byte, key *ec.PublicKey) bool {
	return verifyFixedNoSelfTest(digest, sig, key)
}
