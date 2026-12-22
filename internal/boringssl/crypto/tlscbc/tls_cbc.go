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

// RemovePadding returns false only for an invalid public length.
// Combine outPaddingOK with the MAC result before testing either value.
func RemovePadding(outPaddingOK, outLen *int, in []byte, blockSize, macSize int) bool {
	overhead := 1 + macSize
	if overhead > len(in) {
		return false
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
	paddingOK := subtle.ConstantTimeByteEq(0xff, good)
	paddingLength = (0 - paddingOK) & (paddingLength + 1)
	*outLen = len(in) - paddingLength
	*outPaddingOK = paddingOK
	return true
}

func CopyMAC(in []byte, lenWithoutPadding int) (out [sha1.Size]byte) {
	var rotatedMAC1, rotatedMAC2 [sha1.Size]byte
	rotatedMAC, rotatedMACTmp := &rotatedMAC1, &rotatedMAC2
	macEnd := lenWithoutPadding
	macStart := macEnd - sha1.Size
	scanStart := 0
	if len(in) > sha1.Size+256 {
		scanStart = len(in) - sha1.Size - 256
	}
	rotateOffset, macStarted := 0, 0
	for i, j := scanStart, 0; i < len(in); i, j = i+1, j+1 {
		if j >= sha1.Size {
			j -= sha1.Size
		}
		isMACStart := 0 - subtle.ConstantTimeEq(int32(i), int32(macStart))
		macStarted |= isMACStart
		macEnded := 0 - subtle.ConstantTimeLessOrEq(macEnd, i)
		rotatedMAC[j] |= in[i] & byte(macStarted) &^ byte(macEnded)
		rotateOffset |= j & isMACStart
	}
	for offset := 1; offset < sha1.Size; offset, rotateOffset = offset*2, rotateOffset>>1 {
		skipRotate := byte((rotateOffset & 1) - 1)
		for i, j := 0, offset; i < sha1.Size; i, j = i+1, j+1 {
			if j >= sha1.Size {
				j -= sha1.Size
			}
			rotatedMACTmp[i] = skipRotate&rotatedMAC[i] | (^skipRotate)&rotatedMAC[j]
		}
		rotatedMAC, rotatedMACTmp = rotatedMACTmp, rotatedMAC
	}
	return *rotatedMAC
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
		blockStart := 0
		if i == 0 {
			blockStart = copy(block[:], s.data[:s.num])
		}
		if inputIdx < len(in) {
			copy(block[blockStart:], in[inputIdx:])
		}
		for j := blockStart; j < 64; j++ {
			idx := inputIdx + j - blockStart
			isInBounds := byte(0 - subtle.ConstantTimeLessOrEq(idx+1, length))
			isPaddingByte := byte(0 - subtle.ConstantTimeEq(int32(idx), int32(length)))
			block[j] &= isInBounds
			block[j] |= 0x80 & isPaddingByte
		}
		inputIdx += 64 - blockStart
		isLastBlock := uint32(0 - subtle.ConstantTimeEq(int32(i), int32(lastBlock)))
		for j := 0; j < 4; j++ {
			block[60+j] |= byte(isLastBlock) & lengthBytes[j]
		}
		s.transform(block[:])
		for j := range result {
			result[j] |= isLastBlock & s.h[j]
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
