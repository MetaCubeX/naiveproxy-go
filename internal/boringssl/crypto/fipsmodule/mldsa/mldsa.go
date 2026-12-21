// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/fipsmodule/mldsa/mldsa.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752.

// Package mldsa verifies ML-DSA signatures on the certificate path.
package mldsa

import (
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/fipsmodule/keccak"
)

const degree = 256

type scalar [degree]uint32
type PublicKey struct {
	rho           [32]byte
	t1            []scalar
	publicKeyHash [64]byte
}

func MarshalPublicKey(out *bs.CBB, pub *PublicKey) bool {
	if !out.AddBytes(pub.rho[:]) {
		return false
	}
	var buf []byte
	if !out.AddSpace(&buf, 320*len(pub.t1)) {
		return false
	}
	vectorEncode(buf, pub.t1, 10)
	return true
}

func (p params) ParsePublicKey(pub *PublicKey, in *bs.CBS) bool {
	orig := *in
	if !in.CopyBytes(pub.rho[:]) {
		return false
	}
	var encoded bs.CBS
	if !in.GetBytes(&encoded, 320*p.k) || in.Len() != 0 {
		return false
	}
	pub.t1 = make([]scalar, p.k)
	vectorDecode10(pub.t1, encoded.Data())
	keccak.Keccak(pub.publicKeyHash[:], orig.Data(), keccak.SHAKE256)
	return true
}
