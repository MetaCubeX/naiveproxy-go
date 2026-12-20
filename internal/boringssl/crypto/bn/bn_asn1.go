// Copyright 2015 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/bn/bn_asn1.cc at ac39ea6853833c1f18fd23614091d11855e71752.

// Package bn handles unsigned ASN.1 integers for public keys and signatures.
package bn

import (
	"math/big"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

func ParseASN1Unsigned(c *bs.CBS, out *big.Int) bool {
	var child bs.CBS
	var isNegative bool
	if !c.GetASN1(&child, bs.Integer) || !child.IsValidASN1Integer(&isNegative) {
		return false
	}
	if isNegative {
		return false
	}
	out.SetBytes(child.Data())
	return true
}

func MarshalASN1(b *bs.CBB, n *big.Int) bool {
	if n.Sign() < 0 {
		return false
	}
	var child bs.CBB
	if !b.AddASN1(&child, bs.Integer) ||
		(n.BitLen()%8 == 0 && !child.AddU8(0)) ||
		!toCBBPadded(&child, NumBytes(n), n) ||
		!b.Flush() {
		return false
	}
	return true
}
