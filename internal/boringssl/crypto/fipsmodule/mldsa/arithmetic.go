// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/fipsmodule/mldsa/mldsa.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752.

package mldsa

// Arithmetic for the verification branch of mldsa.cc.inc.
const (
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
