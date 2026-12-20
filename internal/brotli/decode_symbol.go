// Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.
// MIT license. See licenses/brotli.txt.
// Go translation of third_party/brotli/dec/decode.c in NaiveProxy v154.0.8037.49-5.

package brotli

func decodeSymbol(bits uint64, table []huffmanCode, br *bitReader) int {
	pos := int(bits & huffmanTableMask)
	c := table[pos]
	if c.bits > huffmanTableBits {
		nBits := int(c.bits) - huffmanTableBits
		br.dropBits(huffmanTableBits)
		pos += int(c.value) + int((bits>>huffmanTableBits)&bitMask(nBits))
		c = table[pos]
	}
	br.dropBits(int(c.bits))
	return int(c.value)
}

func readSymbol(table []huffmanCode, br *bitReader) int {
	return decodeSymbol(br.get16BitsUnmasked(), table, br)
}

func safeDecodeSymbol(table []huffmanCode, br *bitReader) (int, bool) {
	available := br.getAvailableBits()
	if available == 0 {
		if table[0].bits == 0 {
			return int(table[0].value), true
		}
		return 0, false
	}
	val := br.getBitsUnmasked()
	pos := int(val & huffmanTableMask)
	c := table[pos]
	if c.bits <= huffmanTableBits {
		if int(c.bits) <= available {
			br.dropBits(int(c.bits))
			return int(c.value), true
		}
		return 0, false
	}
	if available <= huffmanTableBits {
		return 0, false
	}
	val = (val & bitMask(int(c.bits))) >> huffmanTableBits
	available -= huffmanTableBits
	c = table[pos+int(c.value)+int(val)]
	if available < int(c.bits) {
		return 0, false
	}
	br.dropBits(huffmanTableBits + int(c.bits))
	return int(c.value), true
}

func safeReadSymbol(table []huffmanCode, br *bitReader) (int, bool) {
	if val, ok := br.safeGetBits(15); ok {
		return decodeSymbol(uint64(val), table, br), true
	}
	return safeDecodeSymbol(table, br)
}

func preloadSymbol(safe bool, table []huffmanCode, br *bitReader) huffmanCode {
	if safe {
		return huffmanCode{}
	}
	return table[br.getBits(huffmanTableBits)]
}

func readPreloadedSymbol(table []huffmanCode, br *bitReader, pre *huffmanCode) byte {
	result := pre.value
	if pre.bits > huffmanTableBits {
		val := br.get16BitsUnmasked()
		ext := int(val&huffmanTableMask) + int(pre.value)
		mask := bitMask(int(pre.bits) - huffmanTableBits)
		br.dropBits(huffmanTableBits)
		ext += int((val >> huffmanTableBits) & mask)
		br.dropBits(int(table[ext].bits))
		result = table[ext].value
	} else {
		br.dropBits(int(pre.bits))
	}
	*pre = preloadSymbol(false, table, br)
	return byte(result)
}

func copyPreloadedSymbolsToU8(table []huffmanCode, br *bitReader, pre *huffmanCode, ringBuffer []byte, pos, limit int) int {
	newLim := int64(br.guardIn - br.nextIn)
	newLim *= 8
	newLim /= 15
	const kMaximalOverread = 4
	posLimit := limit
	if newLim-kMaximalOverread <= int64(limit) {
		posLimit = int(newLim - kMaximalOverread)
	}
	if posLimit < 0 {
		posLimit = 0
	}
	copies := posLimit
	posLimit += pos
	for ; pos < posLimit; pos++ {
		ringBuffer[pos] = readPreloadedSymbol(table, br, pre)
	}
	for br.checkInputAmount() && copies < limit {
		ringBuffer[pos] = readPreloadedSymbol(table, br, pre)
		pos++
		copies++
	}
	return copies
}

func log2Floor(x int) int {
	result := 0
	for x != 0 {
		x >>= 1
		result++
	}
	return result
}
