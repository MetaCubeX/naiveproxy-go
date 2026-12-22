// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/mlkem/mlkem.cc.inc in NaiveProxy v154.0.8037.49-5.

// Package mlkem provides ML-KEM-768 for the TLS hybrid key exchange.
package mlkem

import (
	"crypto/rand"
	"crypto/subtle"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/fipsmodule/keccak"
)

func prf(out []byte, in *[33]byte) {
	keccak.Keccak(out, in[:], keccak.SHAKE256)
}

func prfX2(outs [2][]byte, ins [2]*[33]byte) {
	keccak.ShortX2(outs, [2][]byte{ins[0][:], ins[1][:]}, keccak.SHAKE256)
}

func hashH(out *[32]byte, in []byte) {
	keccak.Keccak(out[:], in, keccak.SHA3_256)
}

func hashG(out *[64]byte, in []byte) {
	keccak.Keccak(out[:], in, keccak.SHA3_512)
}

func kdf(out *[SharedSecretBytes]byte, failureSecret *[32]byte, ciphertext []byte) {
	var st keccak.State
	st.Init(keccak.SHAKE256)
	st.Absorb(failureSecret[:])
	st.Absorb(ciphertext)
	st.Squeeze(out[:])
}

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

func scalarFromKeccakBlockVartime(out *scalar, done *int, block *[168]byte) {
	for i := 0; i < 168 && *done < degree; i += 3 {
		d1 := uint16(block[i]) + 256*uint16(block[i+1]%16)
		d2 := uint16(block[i+1]/16) + 16*uint16(block[i+2])
		if d1 < kPrime {
			out[*done] = d1
			*done++
		}
		if d2 < kPrime && *done < degree {
			out[*done] = d2
			*done++
		}
	}
}

func scalarFromKeccakVartime(out *scalar, state *keccak.State) {
	done := 0
	for done < degree {
		var block [168]byte
		state.Squeeze(block[:])
		scalarFromKeccakBlockVartime(out, &done, &block)
	}
}

func scalarFromKeccakVartimeX2(out [2]*scalar, state *[2]keccak.State) {
	var done [2]int
	for done[0] < degree || done[1] < degree {
		var block [2][168]byte
		keccak.SqueezeX2(state, [2][]byte{block[0][:], block[1][:]})
		scalarFromKeccakBlockVartime(out[0], &done[0], &block[0])
		scalarFromKeccakBlockVartime(out[1], &done[1], &block[1])
	}
}

func scalarCenteredBinomialDistributionEta2(out *scalar, entropy *[128]byte) {
	for i := 0; i < degree; i += 2 {
		b := entropy[i/2]
		value := uint16((b & 1) + ((b >> 1) & 1))
		value -= uint16(((b >> 2) & 1) + ((b >> 3) & 1))
		mask := 0 - (value >> 15)
		out[i] = ((value + kPrime) & mask) | (value &^ mask)
		b >>= 4
		value = uint16((b & 1) + ((b >> 1) & 1))
		value -= uint16(((b >> 2) & 1) + ((b >> 3) & 1))
		mask = 0 - (value >> 15)
		out[i+1] = ((value + kPrime) & mask) | (value &^ mask)
	}
}

func scalarCenteredBinomialDistributionEta2WithPRF(out *scalar, input *[33]byte) {
	var entropy [128]byte
	prf(entropy[:], input)
	scalarCenteredBinomialDistributionEta2(out, &entropy)
}

func scalarCenteredBinomialDistributionEta2WithPRFX2(out *[2]scalar, input *[33]byte) {
	var entropy [2][128]byte
	input1 := *input
	input1[32]++
	entropies := [2][]byte{entropy[0][:], entropy[1][:]}
	inputs := [2]*[33]byte{input, &input1}
	prfX2(entropies, inputs)
	for k := range out {
		scalarCenteredBinomialDistributionEta2(&out[k], &entropy[k])
	}
}

func vectorGenerateSecretEta2(out *vector, counter *byte, seed []byte) {
	var input [33]byte
	copy(input[:32], seed)
	i := 0
	for ; i+2 <= rank; i += 2 {
		input[32] = *counter
		*counter += 2
		scalarCenteredBinomialDistributionEta2WithPRFX2((*[2]scalar)(out[i:]), &input)
	}
	for ; i < rank; i++ {
		input[32] = *counter
		*counter++
		scalarCenteredBinomialDistributionEta2WithPRF(&out[i], &input)
	}
}

func matrixExpandStep(out *scalar, input *[34]byte, i int) {
	input[32] = byte(i / rank)
	input[33] = byte(i % rank)
	var state keccak.State
	state.Init(keccak.SHAKE128)
	state.Absorb(input[:])
	scalarFromKeccakVartime(out, &state)
}

func matrixExpandStepX2(out *matrix, input *[34]byte, i int) {
	input[32] = byte(i / rank)
	input[33] = byte(i % rank)
	var input1 [34]byte
	copy(input1[:32], input[:32])
	input1[32] = byte((i + 1) / rank)
	input1[33] = byte((i + 1) % rank)
	var state [2]keccak.State
	state[0].Init(keccak.SHAKE128)
	state[1].Init(keccak.SHAKE128)
	state[0].Absorb(input[:])
	state[1].Absorb(input1[:])
	outs := [2]*scalar{&out[i/rank][i%rank], &out[(i+1)/rank][(i+1)%rank]}
	scalarFromKeccakVartimeX2(outs, &state)
}

func matrixExpand(out *matrix, rho *[32]byte) {
	var input [34]byte
	copy(input[:32], rho[:])
	i := 0
	for ; i+2 <= rank*rank; i += 2 {
		matrixExpandStepX2(out, &input, i)
	}
	for ; i < rank*rank; i++ {
		matrixExpandStep(&out[i/rank][i%rank], &input, i)
	}
}

func scalarEncode10(out []byte, s *scalar) {
	for i := 0; i < degree; i += 4 {
		s0, s1, s2, s3 := s[i], s[i+1], s[i+2], s[i+3]
		out[0] = byte(s0)
		out[1] = byte(s0>>8 | s1<<2)
		out[2] = byte(s1>>6 | s2<<4)
		out[3] = byte(s2>>4 | s3<<6)
		out[4] = byte(s3 >> 2)
		out = out[5:]
	}
}

func scalarEncode12(out []byte, s *scalar) {
	for i := 0; i < degree; i += 2 {
		s0, s1 := s[i], s[i+1]
		out[0] = byte(s0)
		out[1] = byte(s0>>8 | s1<<4)
		out[2] = byte(s1 >> 4)
		out = out[3:]
	}
}

func scalarEncode4(out []byte, s *scalar) {
	for i := 0; i < degree; i += 2 {
		out[0] = byte(s[i] | s[i+1]<<4)
		out = out[1:]
	}
}

func scalarEncode1(out []byte, s *scalar) {
	for i := 0; i < degree; i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			b |= byte(s[i+j] << j)
		}
		out[i/8] = b
	}
}

func vectorEncode(out []byte, v *vector, bits int) {
	for i := range v {
		dst := out[i*bits*degree/8:]
		switch bits {
		case 10:
			scalarEncode10(dst, &v[i])
		case 12:
			scalarEncode12(dst, &v[i])
		default:
			panic("invalid vector encoding width")
		}
	}
}

func scalarDecode10(out *scalar, in []byte) {
	for i := 0; i < degree; i += 4 {
		out[i] = uint16(in[0]) | uint16(in[1]&3)<<8
		out[i+1] = uint16(in[1]>>2) | uint16(in[2]&15)<<6
		out[i+2] = uint16(in[2]>>4) | uint16(in[3]&63)<<4
		out[i+3] = uint16(in[3]>>6) | uint16(in[4])<<2
		in = in[5:]
	}
}

func scalarDecode4(out *scalar, in []byte) {
	for i := 0; i < degree; i += 2 {
		out[i] = uint16(in[0] & 15)
		out[i+1] = uint16(in[0] >> 4)
		in = in[1:]
	}
}

func scalarDecode1(out *scalar, in []byte) {
	for i := 0; i < degree; i += 8 {
		b := in[i/8]
		for j := 0; j < 8; j++ {
			out[i+j] = uint16(b>>j) & 1
		}
	}
}

func vectorDecode10(out *vector, in []byte) {
	for i := range out {
		scalarDecode10(&out[i], in[i*10*degree/8:])
	}
}

func compress(x uint16, bits int) uint16 {
	shifted := uint32(x) << bits
	product := uint64(shifted) * kBarrettMultiplier
	quotient := uint32(product >> kBarrettShift)
	remainder := shifted - quotient*kPrime
	// Bounded by 2*kPrime, so the top bit is the constant-time less-than flag.
	quotient += (kHalfPrime - remainder) >> 31
	quotient += (kPrime + kHalfPrime - remainder) >> 31
	return uint16(quotient & ((1 << bits) - 1))
}

func decompress(x uint16, bits int) uint16 {
	product := uint32(x) * kPrime
	power := uint32(1) << bits
	remainder := product & (power - 1)
	lower := product >> bits
	return uint16(lower + (remainder >> (bits - 1)))
}

func scalarCompress(s *scalar, bits int) {
	for i := range s {
		s[i] = compress(s[i], bits)
	}
}

func scalarDecompress(s *scalar, bits int) {
	for i := range s {
		s[i] = decompress(s[i], bits)
	}
}

func vectorCompress(v *vector, bits int) {
	for i := range v {
		scalarCompress(&v[i], bits)
	}
}

func vectorDecompress(v *vector, bits int) {
	for i := range v {
		scalarDecompress(&v[i], bits)
	}
}

type publicKey struct {
	t                  vector
	rho, publicKeyHash [32]byte
	m                  matrix
}

type PrivateKey768 struct {
	pub             publicKey
	s               vector
	foFailureSecret [32]byte
}

func decryptCPA(out []byte, priv *PrivateKey768, ciphertext []byte) {
	var u vector
	vectorDecode10(&u, ciphertext)
	vectorDecompress(&u, du)
	vectorNTT(&u)
	var v scalar
	scalarDecode4(&v, ciphertext[compressedVectorSize:])
	scalarDecompress(&v, dv)
	var mask scalar
	scalarInnerProduct(&mask, &priv.s, &u)
	scalarInverseNTT(&mask)
	scalarSub(&v, &mask)
	scalarCompress(&v, 1)
	scalarEncode1(out, &v)
}

func marshalPublicKey(out *bs.CBB, pub *publicKey) bool {
	var v []byte
	if !out.AddSpace(&v, encodedVectorSize) {
		return false
	}
	vectorEncode(v, &pub.t, 12)
	return out.AddBytes(pub.rho[:])
}

func generateKeyExternalSeed(out *[PublicKeyBytes]byte, priv *PrivateKey768, seed *[SeedBytes]byte) {
	var augmentedSeed [33]byte
	copy(augmentedSeed[:32], seed[:])
	augmentedSeed[32] = rank
	var hashed [64]byte
	hashG(&hashed, augmentedSeed[:])
	rho, sigma := hashed[:32], hashed[32:]
	copy(priv.pub.rho[:], rho)
	matrixExpand(&priv.pub.m, &priv.pub.rho)
	var counter byte
	vectorGenerateSecretEta2(&priv.s, &counter, sigma)
	vectorNTT(&priv.s)
	var e vector
	vectorGenerateSecretEta2(&e, &counter, sigma)
	vectorNTT(&e)
	matrixMultTranspose(&priv.pub.t, &priv.pub.m, &priv.s)
	vectorAdd(&priv.pub.t, &e)
	var cbb bs.CBB
	cbb.InitFixed(out[:])
	if !marshalPublicKey(&cbb, &priv.pub) {
		panic("ML-KEM-768: incorrect public key size")
	}
	hashH(&priv.pub.publicKeyHash, out[:])
	copy(priv.foFailureSecret[:], seed[32:])
}

func encryptCPA(out *[CiphertextBytes]byte, pub *publicKey, message, randomness []byte) {
	var counter byte
	var secret vector
	vectorGenerateSecretEta2(&secret, &counter, randomness)
	vectorNTT(&secret)
	var e vector
	vectorGenerateSecretEta2(&e, &counter, randomness)
	var input [33]byte
	copy(input[:32], randomness)
	input[32] = counter
	var scalarError scalar
	scalarCenteredBinomialDistributionEta2WithPRF(&scalarError, &input)
	var u vector
	matrixMult(&u, &pub.m, &secret)
	vectorInverseNTT(&u)
	vectorAdd(&u, &e)
	var v scalar
	scalarInnerProduct(&v, &pub.t, &secret)
	scalarInverseNTT(&v)
	scalarAdd(&v, &scalarError)
	var expandedMessage scalar
	scalarDecode1(&expandedMessage, message)
	scalarDecompress(&expandedMessage, 1)
	scalarAdd(&v, &expandedMessage)
	vectorCompress(&u, du)
	vectorEncode(out[:], &u, 10)
	scalarCompress(&v, dv)
	scalarEncode4(out[compressedVectorSize:], &v)
}

func decap(out *[SharedSecretBytes]byte, ciphertext []byte, priv *PrivateKey768) {
	var decrypted, keyAndRandomness [64]byte
	decryptCPA(decrypted[:32], priv, ciphertext)
	copy(decrypted[32:], priv.pub.publicKeyHash[:])
	hashG(&keyAndRandomness, decrypted[:])
	var expected [CiphertextBytes]byte
	encryptCPA(&expected, &priv.pub, decrypted[:32], keyAndRandomness[32:])
	var failureKey [32]byte
	kdf(&failureKey, &priv.foFailureSecret, ciphertext)
	equal := subtle.ConstantTimeCompare(ciphertext, expected[:])
	for i := range out {
		out[i] = byte(subtle.ConstantTimeSelect(equal, int(keyAndRandomness[i]), int(failureKey[i])))
	}
}

// GenerateKey768 generates the client key share from a fresh 64-byte seed.
func GenerateKey768(out *[PublicKeyBytes]byte, priv *PrivateKey768) error {
	var seed [SeedBytes]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return err
	}
	generateKeyExternalSeed(out, priv, &seed)
	return nil
}

// Decap768 rejects unexpected lengths. As in MLKEM768_decap, correctly sized
// ciphertexts use implicit rejection and never expose the validity bit.
func Decap768(out *[SharedSecretBytes]byte, ciphertext []byte, priv *PrivateKey768) bool {
	if len(ciphertext) != CiphertextBytes {
		_, _ = rand.Read(out[:])
		return false
	}
	decap(out, ciphertext, priv)
	return true
}
