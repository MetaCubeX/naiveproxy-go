// Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/common/entropy_common.c in NaiveProxy v154.0.8037.49-5.

package zstd

import "math/bits"

const (
	hufTableLogMax    = 12
	hufSymbolValueMax = 255
)

func fseReadNCount(normalizedCounter []int16, maxSVPtr, tableLogPtr *uint32, src []byte) int {
	hbSize := len(src)
	istart, iend := 0, hbSize
	ip := istart
	var charnum uint32
	maxSV1 := *maxSVPtr + 1
	previous0 := false
	if hbSize < 8 {
		var buf [8]byte
		copy(buf[:], src)
		countSize := fseReadNCount(normalizedCounter, maxSVPtr, tableLogPtr, buf[:])
		if countSize < 0 {
			return countSize
		}
		if countSize > hbSize {
			return errCorruption
		}
		return countSize
	}
	for i := range normalizedCounter[:maxSV1] {
		normalizedCounter[i] = 0
	}
	bitStream := le.Uint32(src)
	nbBits := int(bitStream&15) + fseMinTableLog
	if nbBits > fseTableLogAbsoluteMax {
		return errTableLogTooLarge
	}
	bitStream >>= 4
	bitCount := 4
	*tableLogPtr = uint32(nbBits)
	remaining := (1 << nbBits) + 1
	threshold := 1 << nbBits
	nbBits++
	for {
		if previous0 {
			repeats := bits.TrailingZeros32(^bitStream|0x80000000) >> 1
			for repeats >= 12 {
				charnum += 36
				if ip <= iend-7 {
					ip += 3
				} else {
					bitCount -= 8 * (iend - 7 - ip)
					bitCount &= 31
					ip = iend - 4
				}
				bitStream = le.Uint32(src[ip:]) >> bitCount
				repeats = bits.TrailingZeros32(^bitStream|0x80000000) >> 1
			}
			charnum += 3 * uint32(repeats)
			bitStream >>= 2 * repeats
			bitCount += 2 * repeats
			charnum += bitStream & 3
			bitCount += 2
			if charnum >= maxSV1 {
				break
			}
			if ip <= iend-7 || ip+(bitCount>>3) <= iend-4 {
				ip += bitCount >> 3
				bitCount &= 7
			} else {
				bitCount -= 8 * (iend - 4 - ip)
				bitCount &= 31
				ip = iend - 4
			}
			bitStream = le.Uint32(src[ip:]) >> bitCount
		}
		max := (2*threshold - 1) - remaining
		var count int
		if bitStream&uint32(threshold-1) < uint32(max) {
			count = int(bitStream & uint32(threshold-1))
			bitCount += nbBits - 1
		} else {
			count = int(bitStream & uint32(2*threshold-1))
			if count >= threshold {
				count -= max
			}
			bitCount += nbBits
		}
		count--
		if count >= 0 {
			remaining -= count
		} else {
			remaining += count
		}
		normalizedCounter[charnum] = int16(count)
		charnum++
		previous0 = count == 0
		if remaining < threshold {
			if remaining <= 1 {
				break
			}
			nbBits = int(highbit32(uint32(remaining))) + 1
			threshold = 1 << (nbBits - 1)
		}
		if charnum >= maxSV1 {
			break
		}
		if ip <= iend-7 || ip+(bitCount>>3) <= iend-4 {
			ip += bitCount >> 3
			bitCount &= 7
		} else {
			bitCount -= 8 * (iend - 4 - ip)
			bitCount &= 31
			ip = iend - 4
		}
		bitStream = le.Uint32(src[ip:]) >> bitCount
	}
	if remaining != 1 {
		return errCorruption
	}
	if charnum > maxSV1 {
		return errMaxSymbolValueTooSmall
	}
	if bitCount > 32 {
		return errCorruption
	}
	*maxSVPtr = charnum - 1
	ip += (bitCount + 7) >> 3
	return ip - istart
}

func hufReadStats(huffWeight []byte, rankStats []uint32, nbSymbolsPtr, tableLogPtr *uint32,
	src []byte, wksp *fseDecompressWksp) int {
	if len(src) == 0 {
		return errSrcSizeWrong
	}
	iSize := int(src[0])
	var oSize int
	if iSize >= 128 {
		oSize = iSize - 127
		iSize = (oSize + 1) / 2
		if iSize+1 > len(src) {
			return errSrcSizeWrong
		}
		if oSize >= len(huffWeight) {
			return errCorruption
		}
		for n := 0; n < oSize; n += 2 {
			huffWeight[n] = src[1+n/2] >> 4
			huffWeight[n+1] = src[1+n/2] & 15
		}
	} else {
		if iSize+1 > len(src) {
			return errSrcSizeWrong
		}
		oSize = fseDecompressWkspBody(huffWeight[:len(huffWeight)-1], src[1:iSize+1], fseWeightTableLog, wksp)
		if oSize < 0 {
			return oSize
		}
	}
	for i := 0; i <= hufTableLogMax; i++ {
		rankStats[i] = 0
	}
	var weightTotal uint32
	for _, w := range huffWeight[:oSize] {
		if w > hufTableLogMax {
			return errCorruption
		}
		rankStats[w]++
		weightTotal += (1 << w) >> 1
	}
	if weightTotal == 0 {
		return errCorruption
	}
	tableLog := highbit32(weightTotal) + 1
	if tableLog > hufTableLogMax {
		return errCorruption
	}
	*tableLogPtr = tableLog
	total := uint32(1) << tableLog
	rest := total - weightTotal
	verif := uint32(1) << highbit32(rest)
	lastWeight := highbit32(rest) + 1
	if verif != rest {
		return errCorruption
	}
	huffWeight[oSize] = byte(lastWeight)
	rankStats[lastWeight]++
	if rankStats[1] < 2 || rankStats[1]&1 != 0 {
		return errCorruption
	}
	*nbSymbolsPtr = uint32(oSize + 1)
	return iSize + 1
}
