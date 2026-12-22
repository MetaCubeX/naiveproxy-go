// Copyright 2018 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/ec/felem.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752.

package ec

import (
	"math/big"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bn"
)

// Only public SPKI coordinates use these field operations. math/big holds
// the ordinary residue where BoringSSL uses an EC_FELEM in Montgomery form.
func felemFromBytes(group *Group, in []byte) *big.Int {
	p := group.Curve.Params().P
	if len(in) != bn.NumBytes(p) {
		return nil
	}
	out := new(big.Int).SetBytes(in)
	if out.Cmp(p) >= 0 {
		return nil
	}
	return out
}

func adjustY(group *Group, y *big.Int, yBit uint) {
	if (yBit^y.Bit(0))&1 != 0 {
		y.Neg(y)
		y.Mod(y, group.Curve.Params().P)
	}
}

func felemSqrt(group *Group, a *big.Int, yBit uint) *big.Int {
	p := group.Curve.Params().P
	if p.Bit(1) == 1 {
		return felemSqrt3Mod4(group, a, yBit)
	}
	sqrt := new(big.Int).ModSqrt(a, p)
	if sqrt == nil {
		return nil
	}
	adjustY(group, sqrt, yBit)
	return sqrt
}

// This is the ec_felem_sqrt_secret path for P-256, P-384 and P-521.
// The Go implementation uses math/big only for public point decoding.
func felemSqrt3Mod4(group *Group, a *big.Int, yBit uint) *big.Int {
	p := group.Curve.Params().P
	exp := new(big.Int).Rsh(p, 2)
	exp.Add(exp, big.NewInt(1))
	out := new(big.Int).Exp(a, exp, p)
	adjustY(group, out, yBit)
	var check big.Int
	check.Mul(out, out)
	check.Sub(&check, a)
	check.Mod(&check, p)
	if check.Sign() != 0 {
		return nil
	}
	return out
}
