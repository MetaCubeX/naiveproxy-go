// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/fipsmodule/mldsa/mldsa.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752.

// Package mldsa verifies ML-DSA signatures on the certificate path.
package mldsa

import (
	"encoding/binary"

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

func scalarEncode10(out []byte, s *scalar) {
	for i := 0; i < degree/4; i++ {
		a, b, c, d := s[4*i], s[4*i+1], s[4*i+2], s[4*i+3]
		out[5*i] = byte(a)
		out[5*i+1] = byte(a>>8 | b<<2)
		out[5*i+2] = byte(b>>6 | c<<4)
		out[5*i+3] = byte(c>>4 | d<<6)
		out[5*i+4] = byte(d >> 2)
	}
}

func scalarDecode10(out *scalar, in []byte) {
	for i := 0; i < degree/4; i++ {
		v := binary.LittleEndian.Uint32(in[5*i:])
		out[4*i] = v & 0x3ff
		out[4*i+1] = (v >> 10) & 0x3ff
		out[4*i+2] = (v >> 20) & 0x3ff
		out[4*i+3] = v>>30 | uint32(in[5*i+4])<<2
	}
}

func vectorEncode10(out []byte, v []scalar) {
	for i := range v {
		scalarEncode10(out[i*10*degree/8:], &v[i])
	}
}

func vectorDecode10(out []scalar, in []byte) {
	for i := range out {
		scalarDecode10(&out[i], in[i*10*degree/8:])
	}
}

func MarshalPublicKey(out *bs.CBB, pub *PublicKey) bool {
	if !out.AddBytes(pub.rho[:]) {
		return false
	}
	var buf []byte
	if !out.AddSpace(&buf, 320*len(pub.t1)) {
		return false
	}
	vectorEncode10(buf, pub.t1)
	return true
}

func ParsePublicKey(pub *PublicKey, in *bs.CBS, k int) bool {
	if k != 4 && k != 6 && k != 8 {
		return false
	}
	orig := *in
	if !in.CopyBytes(pub.rho[:]) {
		return false
	}
	var encoded bs.CBS
	if !in.GetBytes(&encoded, 320*k) || in.Len() != 0 {
		return false
	}
	pub.t1 = make([]scalar, k)
	vectorDecode10(pub.t1, encoded.Data())
	keccak.Keccak(pub.publicKeyHash[:], orig.Data(), keccak.SHAKE256)
	return true
}
