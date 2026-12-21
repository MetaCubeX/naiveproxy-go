// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/cipher/tls_cbc.cc in NaiveProxy v154.0.8037.49-5.

// Package tlscbc handles TLS 1.2 AES-CBC records and their MACs.
package tlscbc

import (
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
)

func RemovePadding(in []byte) (ok int, length int) {
	const overhead = 1 + sha1.Size
	if len(in) < overhead {
		return 0, 0
	}
	paddingLength := int(in[len(in)-1])
	good := uint8(0 - subtle.ConstantTimeLessOrEq(overhead+paddingLength, len(in)))
	toCheck := 256
	if toCheck > len(in) {
		toCheck = len(in)
	}
	for i := 0; i < toCheck; i++ {
		mask := uint8(0 - subtle.ConstantTimeLessOrEq(i, paddingLength))
		b := in[len(in)-1-i]
		good &= ^(mask & (uint8(paddingLength) ^ b))
	}
	ok = subtle.ConstantTimeByteEq(0xff, good)
	paddingLength = (0 - ok) & (paddingLength + 1)
	return ok, len(in) - paddingLength
}

func CopyMAC(in []byte, lenWithoutPadding int) (out [sha1.Size]byte) {
	var a, b [sha1.Size]byte
	rotated, tmp := &a, &b
	macEnd := lenWithoutPadding
	macStart := macEnd - sha1.Size
	scanStart := 0
	if len(in) > sha1.Size+256 {
		scanStart = len(in) - sha1.Size - 256
	}
	offset, started := 0, 0
	for i, j := scanStart, 0; i < len(in); i, j = i+1, j+1 {
		if j >= sha1.Size {
			j -= sha1.Size
		}
		isStart := 0 - subtle.ConstantTimeEq(int32(i), int32(macStart))
		started |= isStart
		ended := 0 - subtle.ConstantTimeLessOrEq(macEnd, i)
		rotated[j] |= in[i] & byte(started) &^ byte(ended)
		offset |= j & isStart
	}
	for n := 1; n < sha1.Size; n, offset = n*2, offset>>1 {
		skip := byte((offset & 1) - 1)
		for i, j := 0, n; i < sha1.Size; i, j = i+1, j+1 {
			if j >= sha1.Size {
				j -= sha1.Size
			}
			tmp[i] = skip&rotated[i] | (^skip)&rotated[j]
		}
		rotated, tmp = tmp, rotated
	}
	return *rotated
}

// sha1FinalWithSecretSuffix hashes an entire public-length trailer but selects
// the state at the actual end of the plaintext using constant-time masks.
func sha1FinalWithSecretSuffix(s *sha1Context, out *[sha1.Size]byte, in []byte, length int) bool {
	maxLenBits := uint(len(in)) << 3
	if s.nh != 0 || maxLenBits>>3 != uint(len(in)) || uint(s.nl)+maxLenBits < maxLenBits || uint(s.nl)+maxLenBits > 0xffffffff {
		return false
	}

	numBlocks := (s.num + length + 1 + 8 + 63) >> 6
	lastBlock := numBlocks - 1
	maxBlocks := (s.num + len(in) + 1 + 8 + 63) >> 6
	totalBits := s.nl + uint32(length<<3)
	var lengthBytes [4]byte
	binary.BigEndian.PutUint32(lengthBytes[:], totalBits)
	var block [64]byte
	var result [5]uint32
	inputIdx := 0
	for i := 0; i < maxBlocks; i++ {
		start := 0
		if i == 0 {
			start = copy(block[:], s.data[:s.num])
		}
		if inputIdx < len(in) {
			copy(block[start:], in[inputIdx:])
		}
		for j := start; j < 64; j++ {
			idx := inputIdx + j - start
			inBounds := byte(0 - subtle.ConstantTimeLessOrEq(idx+1, length))
			pad := byte(0 - subtle.ConstantTimeEq(int32(idx), int32(length)))
			block[j] &= inBounds
			block[j] |= 0x80 & pad
		}
		inputIdx += 64 - start
		last := uint32(0 - subtle.ConstantTimeEq(int32(i), int32(lastBlock)))
		for j := 0; j < 4; j++ {
			block[60+j] |= byte(last) & lengthBytes[j]
		}
		s.transform(block[:])
		for j := range result {
			result[j] |= last & s.h[j]
		}
	}
	for i := range result {
		binary.BigEndian.PutUint32(out[4*i:], result[i])
	}
	return true
}

func DigestRecordSHA1(length [2]byte, ad, body, trailer []byte, trailerLength int, macSecret *[sha1.Size]byte) []byte {
	var pad [64]byte
	copy(pad[:], macSecret[:])
	for i := range pad {
		pad[i] ^= 0x36
	}
	var s sha1Context
	s.init()
	s.update(pad[:])
	s.update(ad)
	s.update(length[:])
	s.update(body)
	var macOut [sha1.Size]byte
	if !sha1FinalWithSecretSuffix(&s, &macOut, trailer, trailerLength) {
		return nil
	}
	s.init()
	for i := range pad {
		pad[i] ^= 0x6a
	}
	s.update(pad[:])
	s.update(macOut[:])
	var mdOut [sha1.Size]byte
	s.final(&mdOut)
	return mdOut[:]
}
