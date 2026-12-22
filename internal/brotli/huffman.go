// Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.
// MIT license. See licenses/brotli.txt.
// Go translation of third_party/brotli/dec/huffman.{c,h} in NaiveProxy v154.0.8037.49-5.

package brotli

import "math/bits"

type huffmanCode struct {
	bits  uint8
	value uint16
}

const huffmanTableBits = 8
const huffmanTableMask = (1 << huffmanTableBits) - 1
const huffmanMaxCodeLength = 15
const huffmanMaxSize26 = 396
const huffmanMaxSize258 = 632
const huffmanMaxSize272 = 646
const huffmanMaxCodeLengthCodeLength = 5

const reverseBitsLowest = 1 << 7

// Use the 8-bit table representation of the key, with Go's bit reversal
// in place of kReverseBits or BROTLI_RBIT.
func reverseBits(num int) int {
	return int(bits.Reverse8(uint8(num)))
}

func replicateValue(table []huffmanCode, step, end int, code huffmanCode) {
	for end > 0 {
		end -= step
		table[end] = code
	}
}

func nextTableBitSize(count *[16]uint16, length, rootBits int) int {
	left := 1 << (length - rootBits)
	for length < huffmanMaxCodeLength {
		left -= int(count[length])
		if left <= 0 {
			break
		}
		length++
		left <<= 1
	}
	return length - rootBits
}

func buildCodeLengthsHuffmanTable(table []huffmanCode, codeLengths *[codeLengthCodes]byte, count *[16]uint16) {
	var sorted [codeLengthCodes]int
	var offset [huffmanMaxCodeLengthCodeLength + 1]int
	symbol := -1
	for bits := 1; bits <= huffmanMaxCodeLengthCodeLength; bits++ {
		symbol += int(count[bits])
		offset[bits] = symbol
	}
	offset[0] = codeLengthCodes - 1
	for symbol = codeLengthCodes; symbol != 0; {
		symbol--
		n := codeLengths[symbol]
		sorted[offset[n]] = symbol
		offset[n]--
	}
	tableSize := 1 << huffmanMaxCodeLengthCodeLength
	if offset[0] == 0 {
		code := huffmanCode{0, uint16(sorted[0])}
		for key := 0; key < tableSize; key++ {
			table[key] = code
		}
		return
	}
	key, keyStep, step := 0, reverseBitsLowest, 2
	symbol = 0
	for bits := 1; bits <= huffmanMaxCodeLengthCodeLength; bits++ {
		for n := count[bits]; n > 0; n-- {
			code := huffmanCode{uint8(bits), uint16(sorted[symbol])}
			symbol++
			replicateValue(table[reverseBits(key):], step, tableSize, code)
			key += keyStep
		}
		step <<= 1
		keyStep >>= 1
	}
}

func buildHuffmanTable(rootTable []huffmanCode, rootBits int, symbolLists []uint16, count *[16]uint16) int {
	maxLength := huffmanMaxCodeLength
	for symbolLists[maxLength] == 0xffff {
		maxLength--
	}
	tableBits := rootBits
	tableSize := 1 << tableBits
	totalSize := tableSize
	if tableBits > maxLength {
		tableBits = maxLength
		tableSize = 1 << tableBits
	}
	key, keyStep, step := 0, reverseBitsLowest, 2
	for bits := 1; bits <= tableBits; bits++ {
		symbol := bits - symbolListsOffset
		for n := count[bits]; n > 0; n-- {
			symbol = int(symbolLists[symbol+symbolListsOffset])
			replicateValue(rootTable[reverseBits(key):], step, tableSize, huffmanCode{uint8(bits), uint16(symbol)})
			key += keyStep
		}
		step <<= 1
		keyStep >>= 1
	}
	for tableSize != totalSize {
		copy(rootTable[tableSize:], rootTable[:tableSize])
		tableSize <<= 1
	}
	keyStep = reverseBitsLowest >> (rootBits - 1)
	subKey, subKeyStep, tablePos := reverseBitsLowest<<1, reverseBitsLowest, 0
	step = 2
	for length := rootBits + 1; length <= maxLength; length++ {
		symbol := length - symbolListsOffset
		for ; count[length] > 0; count[length]-- {
			if subKey == reverseBitsLowest<<1 {
				tablePos += tableSize
				tableBits = nextTableBitSize(count, length, rootBits)
				tableSize = 1 << tableBits
				totalSize += tableSize
				subKey = reverseBits(key)
				key += keyStep
				rootTable[subKey] = huffmanCode{uint8(tableBits + rootBits), uint16(tablePos - subKey)}
				subKey = 0
			}
			symbol = int(symbolLists[symbol+symbolListsOffset])
			replicateValue(rootTable[tablePos+reverseBits(subKey):], step, tableSize, huffmanCode{uint8(length - rootBits), uint16(symbol)})
			subKey += subKeyStep
		}
		step <<= 1
		subKeyStep >>= 1
	}
	return totalSize
}

func buildSimpleHuffmanTable(table []huffmanCode, rootBits int, val []uint16, numSymbols int) int {
	tableSize := 1
	goalSize := 1 << rootBits
	switch numSymbols {
	case 0:
		table[0] = huffmanCode{0, val[0]}
	case 1:
		if val[1] > val[0] {
			table[0] = huffmanCode{1, val[0]}
			table[1] = huffmanCode{1, val[1]}
		} else {
			table[0] = huffmanCode{1, val[1]}
			table[1] = huffmanCode{1, val[0]}
		}
		tableSize = 2
	case 2:
		table[0] = huffmanCode{1, val[0]}
		table[2] = huffmanCode{1, val[0]}
		if val[2] > val[1] {
			table[1] = huffmanCode{2, val[1]}
			table[3] = huffmanCode{2, val[2]}
		} else {
			table[1] = huffmanCode{2, val[2]}
			table[3] = huffmanCode{2, val[1]}
		}
		tableSize = 4
	case 3:
		for i := 0; i < 3; i++ {
			for k := i + 1; k < 4; k++ {
				if val[k] < val[i] {
					val[k], val[i] = val[i], val[k]
				}
			}
		}
		table[0] = huffmanCode{2, val[0]}
		table[2] = huffmanCode{2, val[1]}
		table[1] = huffmanCode{2, val[2]}
		table[3] = huffmanCode{2, val[3]}
		tableSize = 4
	case 4:
		if val[3] < val[2] {
			val[3], val[2] = val[2], val[3]
		}
		table[0] = huffmanCode{1, val[0]}
		table[1] = huffmanCode{2, val[1]}
		table[2] = huffmanCode{1, val[0]}
		table[3] = huffmanCode{3, val[2]}
		table[4] = huffmanCode{1, val[0]}
		table[5] = huffmanCode{2, val[1]}
		table[6] = huffmanCode{1, val[0]}
		table[7] = huffmanCode{3, val[3]}
		tableSize = 8
	}
	for tableSize != goalSize {
		copy(table[tableSize:], table[:tableSize])
		tableSize <<= 1
	}
	return goalSize
}

type huffmanTreeGroup struct {
	htrees                             [][]huffmanCode
	codes                              []huffmanCode
	alphabetSizeMax, alphabetSizeLimit uint16
}
