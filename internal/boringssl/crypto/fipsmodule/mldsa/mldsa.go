// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/mldsa/mldsa.cc.inc and
// crypto/mldsa/mldsa.cc in NaiveProxy v154.0.8037.49-5.

// Package mldsa verifies ML-DSA signatures on the certificate path.
package mldsa

import (
	"bytes"
	"encoding/binary"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/fipsmodule/keccak"
)

const (
	degree                        = 256
	prime                         = 8380417
	primeNegInverse               = 4236238847
	droppedBits                   = 13
	halfPrime                     = (prime - 1) / 2
	inverseDegreeDoubleMontgomery = 41978
)

// Serialized lengths from include/openssl/mldsa.h.
const (
	PublicKeyBytes65 = 1952
	SignatureBytes65 = 3309
	PublicKeyBytes87 = 2592
	SignatureBytes87 = 4627
	PublicKeyBytes44 = 1312
	SignatureBytes44 = 2420
)

type params struct {
	k, l, signatureBytes, tau, lambdaBytes, gamma1Bits, w1Bits, gamma2Divisor, beta, omega int
}

var (
	MLDSA44 = params{4, 4, SignatureBytes44, 39, 16, 17, 6, 88, 78, 80}
	MLDSA65 = params{6, 5, SignatureBytes65, 49, 24, 19, 4, 32, 196, 55}
	MLDSA87 = params{8, 7, SignatureBytes87, 60, 32, 19, 4, 32, 120, 75}
)

type scalar [degree]uint32

func reduceOnce(x uint32) uint32 {
	subtracted := x - prime
	mask := uint32(0) - (subtracted >> 31)
	return mask&x | ^mask&subtracted
}

func reduceFromU32(x uint32) uint32 {
	hi, lo := x>>23, x&((1<<23)-1)
	return reduceOnce((hi << 13) - hi + lo)
}

func absModPrime(x uint32) uint32 {
	mask := x - halfPrime - 1
	mask = 0 - (mask >> 31)
	return mask&x | ^mask&(prime-x)
}

func maximumReduced(x, y uint32) uint32 {
	mask := x - y
	mask = 0 - (mask >> 31)
	return mask&y | ^mask&x
}

func modSub(a, b uint32) uint32 {
	r := a - b
	mask := uint32(0) - (r >> 31)
	return mask&(r+prime) | ^mask&r
}

func scalarAdd(out, lhs, rhs *scalar) {
	for i := range out {
		out[i] = reduceOnce(lhs[i] + rhs[i])
	}
}

func scalarSub(out, lhs, rhs *scalar) {
	for i := range out {
		out[i] = modSub(lhs[i], rhs[i])
	}
}

func reduceMontgomeryPartial(x uint64) uint32 {
	a := uint64(uint32(x) * primeNegInverse)
	b := x + a*prime
	return uint32(b >> 32)
}

func reduceMontgomery(x uint64) uint32 { return reduceOnce(reduceMontgomeryPartial(x)) }

func scalarMultMontgomery(out, lhs, rhs *scalar) {
	for i := range out {
		out[i] = reduceMontgomery(uint64(lhs[i]) * uint64(rhs[i]))
	}
}

func scalarNTT(s *scalar) {
	iter := func(step, offset int) {
		k := 0
		for i := 0; i < step; i++ {
			stepRoot := nttRootsMontgomery[step+i]
			for j := k; j < k+offset; j++ {
				even := s[j]
				odd := reduceMontgomeryPartial(uint64(stepRoot) * uint64(s[j+offset]))
				s[j] = even + odd
				s[j+offset] = even + 2*prime - odd
			}
			k += 2 * offset
		}
	}

	iter(1, 128)
	iter(2, 64)
	iter(4, 32)
	iter(8, 16)
	iter(16, 8)
	iter(32, 4)
	iter(64, 2)
	iter(128, 1)

	for i := range s {
		s[i] = reduceFromU32(s[i])
	}
}

func scalarInverseNTTMontgomery(s *scalar) {
	iter := func(step, offset int) {
		k := 0
		for i := 0; i < step; i++ {
			stepRoot := prime - nttRootsMontgomery[step+(step-1-i)]
			for j := k; j < k+offset; j++ {
				even := s[j]
				odd := s[j+offset]
				s[j] = odd + even
				s[j+offset] = reduceMontgomeryPartial(uint64(stepRoot) * uint64(128*prime+even-odd))
			}
			k += 2 * offset
		}
	}

	iter(128, 1)
	iter(64, 2)
	iter(32, 4)
	iter(16, 8)
	iter(8, 16)
	iter(4, 32)
	iter(2, 64)
	iter(1, 128)

	for i := range s {
		s[i] = reduceMontgomery(uint64(s[i]) * inverseDegreeDoubleMontgomery)
	}
}

func vectorZero(out []scalar) {
	for i := range out {
		out[i] = scalar{}
	}
}

func vectorSub(out, lhs, rhs []scalar) {
	for i := range out {
		scalarSub(&out[i], &lhs[i], &rhs[i])
	}
}

func vectorMultScalarMontgomery(out, lhs []scalar, rhs *scalar) {
	for i := range out {
		scalarMultMontgomery(&out[i], &lhs[i], rhs)
	}
}

func vectorNTT(a []scalar) {
	for i := range a {
		scalarNTT(&a[i])
	}
}

func vectorInverseNTTMontgomery(a []scalar) {
	for i := range a {
		scalarInverseNTTMontgomery(&a[i])
	}
}

func matrixMultMontgomery(out, m, a []scalar) {
	vectorZero(out)
	for i := range out {
		for j := range a {
			var product scalar
			scalarMultMontgomery(&product, &m[i*len(a)+j], &a[j])
			scalarAdd(&out[i], &out[i], &product)
		}
	}
}

func scalePower2Round(r1 uint32) uint32 { return r1 << droppedBits }

func (p params) highBits(x uint32) uint32 {
	r1 := (x + 127) >> 7
	if p.gamma2Divisor == 32 {
		r1 = (r1*1025 + (1 << 21)) >> 22
		r1 &= 15
	} else {
		r1 = (r1*11275 + (1 << 23)) >> 24
		r1 ^= uint32(int32(43-r1)>>31) & r1
	}
	return r1
}

func (p params) decompose(r uint32) (uint32, int32) {
	r1 := p.highBits(r)
	r0 := int32(r) - int32(r1)*2*int32((prime-1)/p.gamma2Divisor)
	r0 -= ((halfPrime - r0) >> 31) & prime
	return r1, r0
}

func (p params) useHintVartime(h, r uint32) uint32 {
	r1, r0 := p.decompose(r)
	if h != 0 {
		if p.gamma2Divisor == 32 {
			if r0 > 0 {
				return (r1 + 1) & 15
			}
			return (r1 - 1) & 15
		}
		if r0 > 0 {
			if r1 == 43 {
				return 0
			}
			return r1 + 1
		}
		if r1 == 0 {
			return 43
		}
		return r1 - 1
	}
	return r1
}

func scalarScalePower2Round(out, in *scalar) {
	for i := range out {
		out[i] = scalePower2Round(in[i])
	}
}

func scalarMax(max *uint32, s *scalar) {
	for i := range s {
		*max = maximumReduced(*max, absModPrime(s[i]))
	}
}

func (p params) scalarUseHintVartime(out, h, r *scalar) {
	for i := range out {
		out[i] = p.useHintVartime(h[i], r[i])
	}
}

func vectorScalePower2Round(out, in []scalar) {
	for i := range out {
		scalarScalePower2Round(&out[i], &in[i])
	}
}

func vectorMax(a []scalar) uint32 {
	var max uint32
	for i := range a {
		scalarMax(&max, &a[i])
	}
	return max
}

func (p params) vectorUseHintVartime(out, h, r []scalar) {
	for i := range out {
		p.scalarUseHintVartime(&out[i], &h[i], &r[i])
	}
}

func scalarEncode4(out []byte, s *scalar) {
	for i := 0; i < degree/2; i++ {
		a := s[2*i]
		b := s[2*i+1]
		out[i] = byte(a | (b << 4))
	}
}

func scalarEncode6(out []byte, s *scalar) {
	for i := 0; i < degree/4; i++ {
		a, b, c, d := s[4*i], s[4*i+1], s[4*i+2], s[4*i+3]
		out[3*i] = byte(a | b<<6)
		out[3*i+1] = byte(b>>2 | c<<4)
		out[3*i+2] = byte(c>>4 | d<<2)
	}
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

func scalarDecodeSigned18(out *scalar, in []byte) bool {
	const max = 1 << 17
	for i := 0; i < degree/4; i++ {
		b := in[9*i:]
		v0 := uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2]&3)<<16
		v1 := uint32(b[2])>>2 | uint32(b[3])<<6 | uint32(b[4]&15)<<14
		v2 := uint32(b[4])>>4 | uint32(b[5])<<4 | uint32(b[6]&63)<<12
		v3 := uint32(b[6])>>6 | uint32(b[7])<<2 | uint32(b[8])<<10
		out[4*i] = modSub(max, v0)
		out[4*i+1] = modSub(max, v1)
		out[4*i+2] = modSub(max, v2)
		out[4*i+3] = modSub(max, v3)
	}
	return true
}

func scalarDecodeSigned20(out *scalar, in []byte) bool {
	const max = 1 << 19
	const mask = (1 << 20) - 1
	for i := 0; i < degree/4; i++ {
		a := binary.LittleEndian.Uint32(in[10*i:])
		b := binary.LittleEndian.Uint32(in[10*i+4:])
		c := binary.LittleEndian.Uint16(in[10*i+8:])
		out[4*i] = modSub(max, a&mask)
		out[4*i+1] = modSub(max, a>>20|(b&255)<<12)
		out[4*i+2] = modSub(max, (b>>8)&mask)
		out[4*i+3] = modSub(max, b>>28|uint32(c)<<4)
	}
	return true
}

func scalarFromKeccakBlockVartime(out *scalar, done *int, block *[168]byte) {
	for i := 0; i < 168 && *done < degree; i += 3 {
		v := uint32(block[i]) | uint32(block[i+1])<<8 | uint32(block[i+2]&0x7f)<<16
		if v < prime {
			out[*done] = v
			(*done)++
		}
	}
}

func scalarFromKeccakVartime(out *scalar, ctx *keccak.State) {
	done := 0
	for done < degree {
		var block [168]byte
		ctx.Squeeze(block[:])
		scalarFromKeccakBlockVartime(out, &done, &block)
	}
}

func scalarFromKeccakVartimeX2(out []scalar, ctx *[2]keccak.State) {
	var done [2]int
	for done[0] < degree || done[1] < degree {
		var blocks [2][168]byte
		keccak.SqueezeX2(ctx, [2][]byte{blocks[0][:], blocks[1][:]})
		scalarFromKeccakBlockVartime(&out[0], &done[0], &blocks[0])
		scalarFromKeccakBlockVartime(&out[1], &done[1], &blocks[1])
	}
}

func scalarSampleInBallVartime(out *scalar, seed []byte, tau int) {
	var ctx keccak.State
	ctx.Init(keccak.SHAKE256)
	ctx.Absorb(seed)
	var block [136]byte
	ctx.Squeeze(block[:])
	signs := binary.LittleEndian.Uint64(block[:])
	offset := 8
	*out = scalar{}
	for i := degree - tau; i < degree; i++ {
		var j int
		for {
			if offset == len(block) {
				ctx.Squeeze(block[:])
				offset = 0
			}
			j = int(block[offset])
			offset++
			if j <= i {
				break
			}
		}
		out[i] = out[j]
		out[j] = modSub(1, 2*uint32(signs&1))
		signs >>= 1
	}
}

func (p params) matrixExpandStep(out *scalar, rho []byte, index int) {
	var ctx keccak.State
	ctx.Init(keccak.SHAKE128)
	ctx.Absorb(rho)
	ctx.Absorb([]byte{byte(index % p.l), byte(index / p.l)})
	scalarFromKeccakVartime(out, &ctx)
}

func (p params) matrixExpandStepX2(out []scalar, rho []byte, index int) {
	var ctx [2]keccak.State
	ctx[0].Init(keccak.SHAKE128)
	ctx[1].Init(keccak.SHAKE128)
	ctx[0].Absorb(rho)
	ctx[1].Absorb(rho)
	ctx[0].Absorb([]byte{byte(index % p.l), byte(index / p.l)})
	ctx[1].Absorb([]byte{byte((index + 1) % p.l), byte((index + 1) / p.l)})
	scalarFromKeccakVartimeX2(out[index:index+2], &ctx)
}

func (p params) matrixExpand(out []scalar, rho []byte) {
	i := 0
	for ; i+2 <= p.k*p.l; i += 2 {
		p.matrixExpandStepX2(out, rho, i)
	}
	for ; i < p.k*p.l; i++ {
		p.matrixExpandStep(&out[i], rho, i)
	}
}

func vectorEncode(out []byte, v []scalar, bits int) {
	for i := range v {
		dst := out[i*bits*degree/8:]
		switch bits {
		case 4:
			scalarEncode4(dst, &v[i])
		case 6:
			scalarEncode6(dst, &v[i])
		case 10:
			scalarEncode10(dst, &v[i])
		default:
			panic("invalid vector encoding width")
		}
	}
}

func vectorDecode10(out []scalar, in []byte) {
	for i := range out {
		scalarDecode10(&out[i], in[i*10*degree/8:])
	}
}

func (p params) vectorDecodeSigned(out []scalar, in []byte) bool {
	bits := p.gamma1Bits + 1
	for i := range out {
		src := in[i*bits*degree/8:]
		if bits == 18 {
			if !scalarDecodeSigned18(&out[i], src) {
				return false
			}
		} else if !scalarDecodeSigned20(&out[i], src) {
			return false
		}
	}
	return true
}

func (p params) w1Encode(out []byte, v []scalar) { vectorEncode(out, v, p.w1Bits) }

func (p params) hintBitUnpack(h []scalar, in []byte) bool {
	vectorZero(h)
	index := 0
	for i := 0; i < p.k; i++ {
		limit := int(in[p.omega+i])
		if limit < index || limit > p.omega {
			return false
		}
		last := -1
		for index < limit {
			pos := int(in[index])
			index++
			if last >= 0 && pos <= last {
				return false
			}
			last = pos
			h[i][pos] = 1
		}
	}
	for ; index < p.omega; index++ {
		if in[index] != 0 {
			return false
		}
	}
	return true
}

type PublicKey struct {
	rho           [32]byte
	t1            []scalar
	publicKeyHash [64]byte
}

type signature struct {
	cTilde []byte
	z, h   []scalar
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

func (p params) parseSignature(sig *signature, in *bs.CBS) bool {
	var z, hint bs.CBS
	return in.CopyBytes(sig.cTilde) &&
		in.GetBytes(&z, (p.gamma1Bits+1)*degree/8*p.l) &&
		p.vectorDecodeSigned(sig.z, z.Data()) &&
		in.GetBytes(&hint, p.omega+p.k) && p.hintBitUnpack(sig.h, hint.Data())
}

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

func (p params) bcmVerify(pub *PublicKey, sig, msg, context []byte) bool {
	if len(context) > 255 {
		panic("ML-DSA: context too long")
	}
	contextPrefix := [2]byte{0, byte(len(context))}
	return p.verifyInternalNoSelfTest(pub, sig, msg, contextPrefix[:], context)
}

// MLDSA{44,65,87}_verify in crypto/mldsa/mldsa.cc. EVP binds the same
// parameter set to public key parsing and signature verification.
func (p params) Verify(pub *PublicKey, sig, msg, context []byte) bool {
	if len(context) > 255 || len(sig) != p.signatureBytes || len(pub.t1) != p.k {
		return false
	}
	return p.bcmVerify(pub, sig, msg, context)
}
