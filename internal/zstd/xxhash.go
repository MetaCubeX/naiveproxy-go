// Copyright (c) Yann Collet - Meta Platforms, Inc
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/common/xxhash.h in NaiveProxy v154.0.8037.49-5.

package zstd

import "math/bits"

const (
	prime64_1 uint64 = 0x9E3779B185EBCA87
	prime64_2 uint64 = 0xC2B2AE3D27D4EB4F
	prime64_3 uint64 = 0x165667B19E3779F9
	prime64_4 uint64 = 0x85EBCA77C2B2AE63
	prime64_5 uint64 = 0x27D4EB2F165667C5
)

type xxh64 struct {
	totalLen uint64
	v        [4]uint64
	mem64    [32]byte
	memSize  uint32
}

func xxh64Round(acc, input uint64) uint64 {
	acc += input * prime64_2
	acc = bits.RotateLeft64(acc, 31)
	acc *= prime64_1
	return acc
}

func xxh64MergeRound(acc, val uint64) uint64 {
	val = xxh64Round(0, val)
	acc ^= val
	acc = acc*prime64_1 + prime64_4
	return acc
}

func xxh64Avalanche(hash uint64) uint64 {
	hash ^= hash >> 33
	hash *= prime64_2
	hash ^= hash >> 29
	hash *= prime64_3
	hash ^= hash >> 32
	return hash
}

func xxh64Finalize(hash uint64, ptr []byte, length uint64) uint64 {
	length &= 31
	for length >= 8 {
		k1 := xxh64Round(0, le.Uint64(ptr))
		ptr = ptr[8:]
		hash ^= k1
		hash = bits.RotateLeft64(hash, 27)*prime64_1 + prime64_4
		length -= 8
	}
	if length >= 4 {
		hash ^= uint64(le.Uint32(ptr)) * prime64_1
		ptr = ptr[4:]
		hash = bits.RotateLeft64(hash, 23)*prime64_2 + prime64_3
		length -= 4
	}
	for length > 0 {
		hash ^= uint64(ptr[0]) * prime64_5
		ptr = ptr[1:]
		hash = bits.RotateLeft64(hash, 11) * prime64_1
		length--
	}
	return xxh64Avalanche(hash)
}

func (statePtr *xxh64) reset(seed uint64) {
	*statePtr = xxh64{}
	statePtr.v[0] = seed + prime64_1 + prime64_2
	statePtr.v[1] = seed + prime64_2
	statePtr.v[2] = seed
	statePtr.v[3] = seed - prime64_1
}

func (state *xxh64) update(input []byte) {
	if input == nil {
		return
	}
	p, bEnd := 0, len(input)
	state.totalLen += uint64(len(input))
	if uint64(state.memSize)+uint64(len(input)) < 32 {
		copy(state.mem64[state.memSize:], input)
		state.memSize += uint32(len(input))
		return
	}
	if state.memSize != 0 {
		copy(state.mem64[state.memSize:], input[:32-state.memSize])
		state.v[0] = xxh64Round(state.v[0], le.Uint64(state.mem64[:]))
		state.v[1] = xxh64Round(state.v[1], le.Uint64(state.mem64[8:]))
		state.v[2] = xxh64Round(state.v[2], le.Uint64(state.mem64[16:]))
		state.v[3] = xxh64Round(state.v[3], le.Uint64(state.mem64[24:]))
		p += 32 - int(state.memSize)
		state.memSize = 0
	}
	if p+32 <= bEnd {
		limit := bEnd - 32
		for p <= limit {
			state.v[0] = xxh64Round(state.v[0], le.Uint64(input[p:]))
			p += 8
			state.v[1] = xxh64Round(state.v[1], le.Uint64(input[p:]))
			p += 8
			state.v[2] = xxh64Round(state.v[2], le.Uint64(input[p:]))
			p += 8
			state.v[3] = xxh64Round(state.v[3], le.Uint64(input[p:]))
			p += 8
		}
	}
	if p < bEnd {
		copy(state.mem64[:], input[p:bEnd])
		state.memSize = uint32(bEnd - p)
	}
}

func (state *xxh64) digest() uint64 {
	var h64 uint64
	if state.totalLen >= 32 {
		h64 = bits.RotateLeft64(state.v[0], 1) + bits.RotateLeft64(state.v[1], 7) +
			bits.RotateLeft64(state.v[2], 12) + bits.RotateLeft64(state.v[3], 18)
		h64 = xxh64MergeRound(h64, state.v[0])
		h64 = xxh64MergeRound(h64, state.v[1])
		h64 = xxh64MergeRound(h64, state.v[2])
		h64 = xxh64MergeRound(h64, state.v[3])
	} else {
		h64 = state.v[2] + prime64_5
	}
	h64 += state.totalLen
	return xxh64Finalize(h64, state.mem64[:], state.totalLen)
}
