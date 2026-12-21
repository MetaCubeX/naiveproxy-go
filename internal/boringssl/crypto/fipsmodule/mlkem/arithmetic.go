// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/mlkem/mlkem.cc.inc in NaiveProxy v154.0.8037.49-5.

package mlkem

const (
	degree             = 256
	kBarrettMultiplier = 1290167
	kBarrettShift      = 32
	kPrime             = 3329
	kLog2Prime         = 12
	kHalfPrime         = (kPrime - 1) / 2
	kInverseDegree     = 3303

	// The default Chromium client negotiates X25519MLKEM768.
	rank                 = 3
	du                   = 10
	dv                   = 4
	encodedVectorSize    = kLog2Prime * degree / 8 * rank
	PublicKeyBytes       = encodedVectorSize + 32
	compressedVectorSize = du * rank * degree / 8
	CiphertextBytes      = compressedVectorSize + dv*degree/8
	SharedSecretBytes    = 32
	SeedBytes            = 64
)

type scalar [degree]uint16
type vector [rank]scalar
type matrix [rank][rank]scalar

func reduceOnce(x uint16) uint16 {
	subtracted := x - kPrime
	mask := 0 - (subtracted >> 15)
	return mask&x | (^mask)&subtracted
}

func reducePartial(x uint32) uint32 {
	product := uint64(x) * kBarrettMultiplier
	quotient := uint32(product >> kBarrettShift)
	return x - quotient*kPrime
}

func reduce(x uint32) uint16 { return reduceOnce(uint16(reducePartial(x))) }

func scalarNTT(s *scalar) {
	iter := func(step, offset int) {
		k := 0
		for i := 0; i < step; i++ {
			stepRoot := uint32(kNTTRoots[step+i])
			for j := k; j < k+offset; j++ {
				even := uint32(s[j])
				odd := reducePartial(stepRoot * uint32(s[j+offset]))
				s[j] = uint16(even + odd)
				s[j+offset] = uint16(even + 2*kPrime - odd)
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

	for i := range s {
		s[i] = reduce(uint32(s[i]))
	}
}

func vectorNTT(a *vector) {
	for i := range a {
		scalarNTT(&a[i])
	}
}

// ITER in scalar_inverse_ntt reads the input directly on the first
// pass. Later passes read and write the same temporary array.
func inverseNTTIter[T uint16 | uint32](c *[degree]uint32, step, offset int, src []T) {
	k := 0
	for i := 0; i < step; i++ {
		stepRoot := uint32(kInverseNTTRoots[step+i])
		for j := k; j < k+offset; j++ {
			even := uint32(src[j])
			odd := uint32(src[j+offset])
			c[j] = odd + even
			c[j+offset] = reducePartial(stepRoot * (128*kPrime + even - odd))
		}
		k += 2 * offset
	}
}

func scalarInverseNTT(s *scalar) {
	var c [degree]uint32
	inverseNTTIter(&c, 64, 2, s[:])
	inverseNTTIter(&c, 32, 4, c[:])
	inverseNTTIter(&c, 16, 8, c[:])
	inverseNTTIter(&c, 8, 16, c[:])
	inverseNTTIter(&c, 4, 32, c[:])
	inverseNTTIter(&c, 2, 64, c[:])
	inverseNTTIter(&c, 1, 128, c[:])

	for i := range s {
		s[i] = reduce(c[i] * kInverseDegree)
	}
}

func vectorInverseNTT(a *vector) {
	for i := range a {
		scalarInverseNTT(&a[i])
	}
}

func scalarAdd(lhs, rhs *scalar) {
	for i := range lhs {
		lhs[i] = reduceOnce(lhs[i] + rhs[i])
	}
}

func scalarSub(lhs, rhs *scalar) {
	for i := range lhs {
		lhs[i] = reduceOnce(lhs[i] - rhs[i] + kPrime)
	}
}

func scalarMult(out, lhs, rhs *scalar) {
	for i := 0; i < degree/2; i++ {
		rr := uint32(lhs[2*i]) * uint32(rhs[2*i])
		ii := uint32(lhs[2*i+1]) * uint32(rhs[2*i+1])
		ri := uint32(lhs[2*i]) * uint32(rhs[2*i+1])
		ir := uint32(lhs[2*i+1]) * uint32(rhs[2*i])
		out[2*i] = reduce(rr + uint32(reduce(ii))*uint32(kModRoots[i]))
		out[2*i+1] = reduce(ir + ri)
	}
}

func vectorAdd(lhs, rhs *vector) {
	for i := range lhs {
		scalarAdd(&lhs[i], &rhs[i])
	}
}

func matrixMult(out *vector, m *matrix, a *vector) {
	*out = vector{}
	for i := 0; i < rank; i++ {
		for j := 0; j < rank; j++ {
			var product scalar
			scalarMult(&product, &m[i][j], &a[j])
			scalarAdd(&out[i], &product)
		}
	}
}

func matrixMultTranspose(out *vector, m *matrix, a *vector) {
	*out = vector{}
	for i := 0; i < rank; i++ {
		for j := 0; j < rank; j++ {
			var product scalar
			scalarMult(&product, &m[j][i], &a[j])
			scalarAdd(&out[i], &product)
		}
	}
}

func scalarInnerProduct(out *scalar, lhs, rhs *vector) {
	*out = scalar{}
	for i := 0; i < rank; i++ {
		var product scalar
		scalarMult(&product, &lhs[i], &rhs[i])
		scalarAdd(out, &product)
	}
}
