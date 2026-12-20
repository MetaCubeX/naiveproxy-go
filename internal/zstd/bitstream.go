// Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/common/bitstream.h in NaiveProxy v154.0.8037.49-5.

package zstd

// Use the upstream 64-bit BitContainerType, including on 32-bit hosts.
const bitContainerBytes = 8
const bitContainerBits = bitContainerBytes * 8

type bitDStream struct {
	bitContainer uint64
	bitsConsumed uint32
	ptr          int
	src          []byte
}

type bitDStreamStatus uint32

const (
	unfinished bitDStreamStatus = iota
	endOfBuffer
	completed
	overflow
)

func (bitD *bitDStream) init(src []byte) int {
	srcSize := len(src)
	if srcSize < 1 {
		*bitD = bitDStream{}
		return errSrcSizeWrong
	}
	bitD.src = src
	if srcSize >= bitContainerBytes {
		bitD.ptr = srcSize - bitContainerBytes
		bitD.bitContainer = le.Uint64(src[bitD.ptr:])
		lastByte := src[srcSize-1]
		bitD.bitsConsumed = 0
		if lastByte != 0 {
			bitD.bitsConsumed = 8 - highbit32(uint32(lastByte))
		}
		if lastByte == 0 {
			return errGeneric
		}
	} else {
		bitD.ptr = 0
		bitD.bitContainer = uint64(src[0])
		switch srcSize {
		case 7:
			bitD.bitContainer += uint64(src[6]) << (bitContainerBits - 16)
			fallthrough
		case 6:
			bitD.bitContainer += uint64(src[5]) << (bitContainerBits - 24)
			fallthrough
		case 5:
			bitD.bitContainer += uint64(src[4]) << (bitContainerBits - 32)
			fallthrough
		case 4:
			bitD.bitContainer += uint64(src[3]) << 24
			fallthrough
		case 3:
			bitD.bitContainer += uint64(src[2]) << 16
			fallthrough
		case 2:
			bitD.bitContainer += uint64(src[1]) << 8
		}
		lastByte := src[srcSize-1]
		bitD.bitsConsumed = 0
		if lastByte != 0 {
			bitD.bitsConsumed = 8 - highbit32(uint32(lastByte))
		}
		if lastByte == 0 {
			return errCorruption
		}
		bitD.bitsConsumed += uint32(bitContainerBytes-srcSize) * 8
	}
	return srcSize
}

func getMiddleBits(bitContainer uint64, start, nbBits uint32) uint64 {
	const regMask = bitContainerBits - 1
	return (bitContainer >> (start & regMask)) & uint64(bitMask[nbBits])
}

func (bitD *bitDStream) lookBits(nbBits uint32) uint64 {
	return getMiddleBits(bitD.bitContainer, bitContainerBits-bitD.bitsConsumed-nbBits, nbBits)
}

func (bitD *bitDStream) lookBitsFast(nbBits uint32) uint64 {
	const regMask = bitContainerBits - 1
	return (bitD.bitContainer << (bitD.bitsConsumed & regMask)) >> ((regMask + 1 - nbBits) & regMask)
}

func (bitD *bitDStream) skipBits(nbBits uint32) { bitD.bitsConsumed += nbBits }

func (bitD *bitDStream) readBits(nbBits uint32) uint64 {
	value := bitD.lookBits(nbBits)
	bitD.skipBits(nbBits)
	return value
}

func (bitD *bitDStream) readBitsFast(nbBits uint32) uint64 {
	value := bitD.lookBitsFast(nbBits)
	bitD.skipBits(nbBits)
	return value
}

func (bitD *bitDStream) reloadInternal() bitDStreamStatus {
	bitD.ptr -= int(bitD.bitsConsumed >> 3)
	bitD.bitsConsumed &= 7
	bitD.bitContainer = le.Uint64(bitD.src[bitD.ptr:])
	return unfinished
}

func (bitD *bitDStream) reloadFast() bitDStreamStatus {
	if bitD.ptr < bitContainerBytes {
		return overflow
	}
	return bitD.reloadInternal()
}

func (bitD *bitDStream) reload() bitDStreamStatus {
	if bitD.bitsConsumed > bitContainerBits {
		// A sentinel outside the source stands for the C zeroFilled pointer.
		bitD.ptr = -1
		return overflow
	}
	if bitD.ptr >= bitContainerBytes {
		return bitD.reloadInternal()
	}
	if bitD.ptr == 0 {
		if bitD.bitsConsumed < bitContainerBits {
			return endOfBuffer
		}
		return completed
	}
	nbBytes := bitD.bitsConsumed >> 3
	result := unfinished
	if int(nbBytes) > bitD.ptr {
		nbBytes = uint32(bitD.ptr)
		result = endOfBuffer
	}
	bitD.ptr -= int(nbBytes)
	bitD.bitsConsumed -= nbBytes * 8
	bitD.bitContainer = le.Uint64(bitD.src[bitD.ptr:])
	return result
}

func (bitD *bitDStream) end() bool { return bitD.ptr == 0 && bitD.bitsConsumed == bitContainerBits }
