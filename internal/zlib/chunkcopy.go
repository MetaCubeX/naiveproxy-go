// Copyright (C) 2017 ARM, Inc.
// Copyright 2017 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.
// Go translation of third_party/zlib/contrib/optimizations/chunkcopy.h
// in NaiveProxy v154.0.8037.49-5.

package zlib

import "encoding/binary"

// INFLATE_CHUNK_GENERIC represents each 128-bit register as 16 bytes.
type vec128i [16]byte

const chunkCopyChunkSize = len(vec128i{})

func loadChunk(s []byte) vec128i {
	return vec128i(s)
}

func storeChunk(d []byte, v vec128i) {
	*(*vec128i)(d) = v
}

// Chunk copies can touch bytes beyond the returned position. Callers
// provide at least one whole chunk or use the bounded helpers below.
func chunkCopyCore(dst []byte, out int, from []byte, length int) int {
	length--
	bump := length%chunkCopyChunkSize + 1
	storeChunk(dst[out:], loadChunk(from))
	out += bump
	from = from[bump:]
	length /= chunkCopyChunkSize
	for ; length > 0; length-- {
		storeChunk(dst[out:], loadChunk(from))
		out += chunkCopyChunkSize
		from = from[chunkCopyChunkSize:]
	}
	return out
}

func chunkCopyCoreSafe(dst []byte, out int, from []byte, length, limit int) int {
	if limit-out < chunkCopyChunkSize {
		if length&8 != 0 {
			copy(dst[out:], from[:8])
			out += 8
			from = from[8:]
		}
		if length&4 != 0 {
			copy(dst[out:], from[:4])
			out += 4
			from = from[4:]
		}
		if length&2 != 0 {
			copy(dst[out:], from[:2])
			out += 2
			from = from[2:]
		}
		if length&1 != 0 {
			dst[out] = from[0]
			out++
		}
		return out
	}
	return chunkCopyCore(dst, out, from, length)
}

func chunkUnrollRelaxed(dst []byte, out int, dist, length *int) int {
	from := dst[out-*dist:]
	for *dist < *length && *dist < chunkCopyChunkSize {
		storeChunk(dst[out:], loadChunk(from))
		out += *dist
		*length -= *dist
		*dist += *dist
	}
	return out
}

func vLoad64Dup(src []byte) (out vec128i) {
	in := [8]byte(src)
	for i := 0; i < len(out); i += len(in) {
		copy(out[i:], in[:])
	}
	return out
}

func vLoad32Dup(src []byte) (out vec128i) {
	in := [4]byte(src)
	for i := 0; i < len(out); i += len(in) {
		copy(out[i:], in[:])
	}
	return out
}

func vLoad16Dup(src []byte) (out vec128i) {
	in := [2]byte(src)
	for i := 0; i < len(out); i += len(in) {
		copy(out[i:], in[:])
	}
	return out
}

func vLoad8Dup(src []byte) (out vec128i) {
	in := src[0]
	for i := range out {
		out[i] = in
	}
	return out
}

func vStore128(dst []byte, v vec128i) {
	*(*vec128i)(dst) = v
}

func chunkSetCore(dst []byte, out, period, length int) int {
	var v vec128i
	bump := (length-1)%len(v) + 1
	switch period {
	case 1:
		v = vLoad8Dup(dst[out-1:])
		vStore128(dst[out:], v)
		out += bump
		length -= bump
		for length > 0 {
			vStore128(dst[out:], v)
			out += len(v)
			length -= len(v)
		}
		return out
	case 2:
		v = vLoad16Dup(dst[out-2:])
		vStore128(dst[out:], v)
		out += bump
		length -= bump
		if length > 0 {
			v = vLoad16Dup(dst[out-2:])
			for length > 0 {
				vStore128(dst[out:], v)
				out += len(v)
				length -= len(v)
			}
		}
		return out
	case 4:
		v = vLoad32Dup(dst[out-4:])
		vStore128(dst[out:], v)
		out += bump
		length -= bump
		if length > 0 {
			v = vLoad32Dup(dst[out-4:])
			for length > 0 {
				vStore128(dst[out:], v)
				out += len(v)
				length -= len(v)
			}
		}
		return out
	case 8:
		v = vLoad64Dup(dst[out-8:])
		vStore128(dst[out:], v)
		out += bump
		length -= bump
		if length > 0 {
			v = vLoad64Dup(dst[out-8:])
			for length > 0 {
				vStore128(dst[out:], v)
				out += len(v)
				length -= len(v)
			}
		}
		return out
	}
	out = chunkUnrollRelaxed(dst, out, &period, &length)
	return chunkCopyCore(dst, out, dst[out-period:], length)
}

func chunkCopySafe(dst []byte, out int, from []byte, length, limit int) int {
	return chunkCopyCoreSafe(dst, out, from, length, limit)
}

func chunkCopyLappedRelaxed(dst []byte, out, dist, length int) int {
	if dist < length && dist < chunkCopyChunkSize {
		return chunkSetCore(dst, out, dist, length)
	}
	return chunkCopyCore(dst, out, dst[out-dist:], length)
}

func chunkCopyLappedSafe(dst []byte, out, dist, length, limit int) int {
	if limit-out < 3*chunkCopyChunkSize {
		for ; length > 0; length-- {
			dst[out] = dst[out-dist]
			out++
		}
		return out
	}
	return chunkCopyLappedRelaxed(dst, out, dist, length)
}

// The Clang path on AArch64 and x86-64 uses the lapped copy.
func chunkCopySafeUgly(dst []byte, out, dist, length, limit int) int {
	return chunkCopyLappedSafe(dst, out, dist, length, limit)
}

func read64LE(in []byte) uint64 {
	return binary.LittleEndian.Uint64(in)
}
