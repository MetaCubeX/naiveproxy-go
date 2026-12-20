// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/fipsmodule/mldsa/mldsa.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752.

package mldsa

import (
	"bytes"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/fipsmodule/keccak"
)

func (p params) verifyMuNoSelfTest(pub *PublicKey, encoded, mu []byte) bool {
	// BoringSSL puts the large intermediates in one Values object.
	// Slice a single backing array in field order, with separate capacity
	// limits for each vector. The supported K values are 4, 6 and 8.
	var values struct {
		sign                      signature
		aNTT, zNTT, azNTT, ct1NTT []scalar
	}
	storage := make([]scalar, p.l+p.k+p.k*p.l+p.l+p.k+p.k)
	take := func(n int) []scalar {
		v := storage[:n:n]
		storage = storage[n:]
		return v
	}
	var challenge [2 * 32]byte
	values.sign = signature{challenge[:2*p.lambdaBytes], take(p.l), take(p.k)}
	values.aNTT = take(p.k * p.l)
	values.zNTT = take(p.l)
	values.azNTT = take(p.k)
	values.ct1NTT = take(p.k)

	var cbs bs.CBS
	cbs.Init(encoded)
	if !p.parseSignature(&values.sign, &cbs) {
		return false
	}

	p.matrixExpand(values.aNTT, pub.rho[:])
	var cNTT scalar
	scalarSampleInBallVartime(&cNTT, values.sign.cTilde, p.tau)
	scalarNTT(&cNTT)
	copy(values.zNTT, values.sign.z)
	vectorNTT(values.zNTT)
	matrixMultMontgomery(values.azNTT, values.aNTT, values.zNTT)

	vectorScalePower2Round(values.ct1NTT, pub.t1)
	vectorNTT(values.ct1NTT)
	vectorMultScalarMontgomery(values.ct1NTT, values.ct1NTT, &cNTT)
	w1 := values.azNTT
	vectorSub(w1, values.azNTT, values.ct1NTT)
	vectorInverseNTTMontgomery(w1)
	p.vectorUseHintVartime(w1, values.sign.h, w1)

	// The largest w1 and challenge encodings are those of ML-DSA-87.
	var w1Encoded [4 * degree / 8 * 8]byte
	encodedW1 := w1Encoded[:p.w1Bits*degree/8*p.k]
	p.w1Encode(encodedW1, w1)
	var cTildeBuf [2 * 32]byte
	cTilde := cTildeBuf[:2*p.lambdaBytes]
	var ctx keccak.State
	ctx.Init(keccak.SHAKE256)
	ctx.Absorb(mu)
	ctx.Absorb(encodedW1)
	ctx.Squeeze(cTilde)
	zMax := vectorMax(values.sign.z)
	return zMax < uint32((1<<p.gamma1Bits)-p.beta) && bytes.Equal(cTilde, values.sign.cTilde)
}

func (p params) verifyInternalNoSelfTest(pub *PublicKey, sig, msg, prefix, context []byte) bool {
	var mu [64]byte
	var ctx keccak.State
	ctx.Init(keccak.SHAKE256)
	ctx.Absorb(pub.publicKeyHash[:])
	ctx.Absorb(prefix)
	ctx.Absorb(context)
	ctx.Absorb(msg)
	ctx.Squeeze(mu[:])
	return p.verifyMuNoSelfTest(pub, sig, mu[:])
}

// Verify combines the MLDSA{44,65,87}_verify entry points in crypto/mldsa/mldsa.cc.
func Verify(pub *PublicKey, sig, msg, context []byte) bool {
	var p params
	switch len(pub.t1) {
	case 4:
		p = params44
	case 6:
		p = params65
	case 8:
		p = params87
	default:
		return false
	}
	if len(context) > 255 || len(sig) != p.signatureBytes {
		return false
	}
	return p.verify(pub, sig, msg, context)
}

func (p params) verify(pub *PublicKey, sig, msg, context []byte) bool {
	if len(context) > 255 {
		panic("ML-DSA: context too long")
	}
	contextPrefix := [2]byte{0, byte(len(context))}
	return p.verifyInternalNoSelfTest(pub, sig, msg, contextPrefix[:], context)
}
