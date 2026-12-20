// Copyright 2000-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/rsa/rsa_asn1.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package rsa

import (
	"math/big"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bn"
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

// Only public keys without RSA_FLAG_LARGE_PUBLIC_EXPONENT are used by
// RSA_parse_public_key. Keep the exponent as a BIGNUM even on 32-bit hosts.
type PublicKey struct{ N, E *big.Int }

func parseInteger(c *bs.CBS, out **big.Int) bool {
	*out = new(big.Int)
	return bn.ParseASN1Unsigned(c, *out)
}

func marshalInteger(b *bs.CBB, n *big.Int) bool {
	if n == nil {
		return false
	}
	return bn.MarshalASN1(b, n)
}

func ParsePublicKey(c *bs.CBS) *PublicKey {
	ret := new(PublicKey)
	var child bs.CBS
	if !c.GetASN1(&child, bs.Sequence) ||
		!parseInteger(&child, &ret.N) ||
		!parseInteger(&child, &ret.E) ||
		child.Len() != 0 {
		return nil
	}
	if !CheckKey(ret) {
		return nil
	}
	return ret
}

func PublicKeyFromBytes(in []byte) *PublicKey {
	var c bs.CBS
	c.Init(in)
	ret := ParsePublicKey(&c)
	if ret == nil || c.Len() != 0 {
		return nil
	}
	return ret
}

func MarshalPublicKey(b *bs.CBB, key *PublicKey) bool {
	var child bs.CBB
	if !b.AddASN1(&child, bs.Sequence) ||
		!marshalInteger(&child, key.N) ||
		!marshalInteger(&child, key.E) ||
		!b.Flush() {
		return false
	}
	return true
}
