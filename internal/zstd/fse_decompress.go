// Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/common/fse_decompress.c in NaiveProxy v154.0.8037.49-5.

package zstd

// HUF_readStats_body is the only caller. Its workspace holds a table
// with a maximum log of six and eight bytes of spread write-ahead.
const fseWeightTableLog = 6

func (t *fseTable) buildDTable(normalizedCounter []int16, tableLog uint32, wksp *fseDecompressWksp) int {
	tableDecode := t.table[:]
	symbolNext, spread := &wksp.symbolNext, &wksp.spread
	maxSV1 := len(normalizedCounter)
	tableSize := 1 << tableLog
	highThreshold := tableSize - 1
	if maxSV1 > fseMaxSymbolValue+1 {
		return errMaxSymbolValueTooLarge
	}
	if tableLog > fseWeightTableLog {
		return errTableLogTooLarge
	}

	t.tableLog = uint16(tableLog)
	t.fastMode = 1
	largeLimit := int16(1 << (tableLog - 1))
	for s := 0; s < maxSV1; s++ {
		if normalizedCounter[s] == -1 {
			tableDecode[highThreshold].symbol = byte(s)
			highThreshold--
			symbolNext[s] = 1
		} else {
			if normalizedCounter[s] >= largeLimit {
				t.fastMode = 0
			}
			symbolNext[s] = uint16(normalizedCounter[s])
		}
	}

	if highThreshold == tableSize-1 {
		tableMask := tableSize - 1
		step := fseTableStep(tableSize)
		const add uint64 = 0x0101010101010101
		pos := 0
		var sv uint64
		for s := 0; s < maxSV1; s++ {
			n := int(normalizedCounter[s])
			le.PutUint64(spread[pos:], sv)
			for i := 8; i < n; i += 8 {
				le.PutUint64(spread[pos+i:], sv)
			}
			pos += n
			sv += add
		}
		position := 0
		const unroll = 2
		for s := 0; s < tableSize; s += unroll {
			for u := 0; u < unroll; u++ {
				uPosition := (position + u*step) & tableMask
				tableDecode[uPosition].symbol = spread[s+u]
			}
			position = (position + unroll*step) & tableMask
		}
	} else {
		tableMask := tableSize - 1
		step := fseTableStep(tableSize)
		position := 0
		for s := 0; s < maxSV1; s++ {
			for i := 0; i < int(normalizedCounter[s]); i++ {
				tableDecode[position].symbol = byte(s)
				position = (position + step) & tableMask
				for position > highThreshold {
					position = (position + step) & tableMask
				}
			}
		}
		if position != 0 {
			return errGeneric
		}
	}

	for u := 0; u < tableSize; u++ {
		symbol := tableDecode[u].symbol
		nextState := uint32(symbolNext[symbol])
		symbolNext[symbol]++
		tableDecode[u].nbBits = byte(tableLog - highbit32(nextState))
		tableDecode[u].newState = uint16((nextState << tableDecode[u].nbBits) - uint32(tableSize))
	}
	return 0
}

// FSE_GETSYMBOL in FSE_decompress_usingDTable_generic.
func (s *fseDState) getSymbol(bitD *bitDStream, fast bool) byte {
	if fast {
		return s.decodeSymbolFast(bitD)
	}
	return s.decodeSymbol(bitD)
}

func (t *fseTable) decompressUsingDTable(dst, src []byte, fast bool) int {
	op, omax := 0, len(dst)
	olimit := omax - 3
	var bitD bitDStream
	if r := bitD.init(src); r < 0 {
		return r
	}
	state1 := t.initDState(&bitD)
	state2 := t.initDState(&bitD)
	if bitD.reload() == overflow {
		return errCorruption
	}
	for ; bitD.reload() == unfinished && op < olimit; op += 4 {
		dst[op] = state1.getSymbol(&bitD, fast)
		dst[op+1] = state2.getSymbol(&bitD, fast)
		dst[op+2] = state1.getSymbol(&bitD, fast)
		dst[op+3] = state2.getSymbol(&bitD, fast)
	}
	for {
		if op > omax-2 {
			return errDstSizeTooSmall
		}
		dst[op] = state1.getSymbol(&bitD, fast)
		op++
		if bitD.reload() == overflow {
			dst[op] = state2.getSymbol(&bitD, fast)
			op++
			break
		}
		if op > omax-2 {
			return errDstSizeTooSmall
		}
		dst[op] = state2.getSymbol(&bitD, fast)
		op++
		if bitD.reload() == overflow {
			dst[op] = state1.getSymbol(&bitD, fast)
			op++
			break
		}
	}
	return op
}

// FSE_DecompressWksp followed by the decoding table and its build space.
// The only caller uses the six-bit table for compressed Huffman weights.
type fseDecompressWksp struct {
	ncount     [fseMaxSymbolValue + 1]int16
	dtable     fseTable
	symbolNext [fseMaxSymbolValue + 1]uint16
	spread     [1<<fseWeightTableLog + 8]byte
}

func fseDecompressWkspBody(dst, src []byte, maxLog uint32, wksp *fseDecompressWksp) int {
	ip := 0
	var tableLog uint32
	maxSymbolValue := uint32(fseMaxSymbolValue)
	ncount, dtable := &wksp.ncount, &wksp.dtable
	ncountLength := fseReadNCount(ncount[:], &maxSymbolValue, &tableLog, src)
	if ncountLength < 0 {
		return ncountLength
	}
	if tableLog > maxLog {
		return errTableLogTooLarge
	}
	ip += ncountLength
	if r := dtable.buildDTable(ncount[:maxSymbolValue+1], tableLog, wksp); r < 0 {
		return r
	}
	if dtable.fastMode != 0 {
		return dtable.decompressUsingDTable(dst, src[ip:], true)
	}
	return dtable.decompressUsingDTable(dst, src[ip:], false)
}
