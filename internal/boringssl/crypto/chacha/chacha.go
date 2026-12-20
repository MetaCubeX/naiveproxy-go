// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of crypto/chacha/chacha.cc in NaiveProxy v154.0.8037.49-5.

// Package chacha implements ChaCha20, Poly1305 and their AEAD construction.
package chacha

import (
	"encoding/binary"
	"math/bits"
)

// Adapted by BoringSSL from the public domain eSTREAM code by D. Bernstein.
func quarterRound(x *[16]uint32, a, b, c, d int) {
	x[a] += x[b]
	x[d] = bits.RotateLeft32(x[d]^x[a], 16)
	x[c] += x[d]
	x[b] = bits.RotateLeft32(x[b]^x[c], 12)
	x[a] += x[b]
	x[d] = bits.RotateLeft32(x[d]^x[a], 8)
	x[c] += x[d]
	x[b] = bits.RotateLeft32(x[b]^x[c], 7)
}

func chachaCore(out *[64]byte, input *[16]uint32) {
	x := *input
	for i := 20; i > 0; i -= 2 {
		quarterRound(&x, 0, 4, 8, 12)
		quarterRound(&x, 1, 5, 9, 13)
		quarterRound(&x, 2, 6, 10, 14)
		quarterRound(&x, 3, 7, 11, 15)
		quarterRound(&x, 0, 5, 10, 15)
		quarterRound(&x, 1, 6, 11, 12)
		quarterRound(&x, 2, 7, 8, 13)
		quarterRound(&x, 3, 4, 9, 14)
	}
	for i := range x {
		x[i] += input[i]
	}
	for i := range x {
		binary.LittleEndian.PutUint32(out[4*i:], x[i])
	}
}

// ChaCha20 XORs in into out, starting at the given 32-bit counter.
// The input and output must be identical or disjoint.
func ChaCha20(out, in, key, nonce []byte, counter uint32) {
	if len(out) < len(in) || len(key) != 32 || len(nonce) != 12 {
		panic("ChaCha20: invalid buffer size")
	}
	const sigma = "expand 32-byte k"
	var input [16]uint32
	var buf [64]byte
	input[0] = binary.LittleEndian.Uint32([]byte(sigma[0:]))
	input[1] = binary.LittleEndian.Uint32([]byte(sigma[4:]))
	input[2] = binary.LittleEndian.Uint32([]byte(sigma[8:]))
	input[3] = binary.LittleEndian.Uint32([]byte(sigma[12:]))
	input[4] = binary.LittleEndian.Uint32(key[0:])
	input[5] = binary.LittleEndian.Uint32(key[4:])
	input[6] = binary.LittleEndian.Uint32(key[8:])
	input[7] = binary.LittleEndian.Uint32(key[12:])
	input[8] = binary.LittleEndian.Uint32(key[16:])
	input[9] = binary.LittleEndian.Uint32(key[20:])
	input[10] = binary.LittleEndian.Uint32(key[24:])
	input[11] = binary.LittleEndian.Uint32(key[28:])
	input[12] = counter
	input[13] = binary.LittleEndian.Uint32(nonce[0:])
	input[14] = binary.LittleEndian.Uint32(nonce[4:])
	input[15] = binary.LittleEndian.Uint32(nonce[8:])
	for len(in) > 0 {
		todo := len(buf)
		if len(in) < todo {
			todo = len(in)
		}
		chachaCore(&buf, &input)
		for i := 0; i < todo; i++ {
			out[i] = in[i] ^ buf[i]
		}
		out = out[todo:]
		in = in[todo:]
		input[12]++
	}
}
