// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/fipsmodule/mlkem/mlkem.cc.inc in NaiveProxy v154.0.8037.49-5.

package mlkem

import "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/fipsmodule/keccak"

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
