// Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/decompress/huf_decompress.c in NaiveProxy v154.0.8037.49-5.

package zstd

// X1 entries are two bytes (nbBits, symbol). X2 entries are four bytes
// (sequence[2], nbBits, length). Both views share the same little-endian table.
type dTableDesc struct {
	maxTableLog, tableType, tableLog, reserved byte
}

type hufDTable struct {
	dTableDesc
	table [4 << hufDTableCapacityLog]byte
}

const hufFastTableLog = 11

func hufDEltX1Set4(symbol, nbBits byte) uint64 {
	d4 := uint64(symbol)<<8 + uint64(nbBits)
	d4 *= 0x0001000100010001
	return d4
}

func hufRescaleStats(huffWeight []byte, rankVal []uint32, nbSymbols, tableLog, targetTableLog uint32) uint32 {
	if tableLog > targetTableLog {
		return tableLog
	}
	if tableLog < targetTableLog {
		scale := targetTableLog - tableLog
		for s := uint32(0); s < nbSymbols; s++ {
			if huffWeight[s] != 0 {
				huffWeight[s] += byte(scale)
			}
		}
		for s := targetTableLog; s > scale; s-- {
			rankVal[s] = rankVal[s-scale]
		}
		for s := scale; s > 0; s-- {
			rankVal[s] = 0
		}
	}
	return targetTableLog
}

// HUF_ReadDTableX2_Workspace also provides the smaller X1 workspace.
// The two decoders never build a table at the same time.
type hufReadDTableWorkspace struct {
	rankVal                  [hufTableLogMax]rankValCol
	rankStats                [hufTableLogMax + 1]uint32
	rankStart0               [hufTableLogMax + 3]uint32
	sortedSymbol, weightList [hufSymbolValueMax + 1]byte
	calleeWksp               fseDecompressWksp
}

func (t *hufDTable) readDTableX1(src []byte, wksp *hufReadDTableWorkspace) int {
	var tableLog, nbSymbols uint32
	dt := t.table[:]
	rankVal, rankStart := &wksp.rankStats, &wksp.rankStart0
	symbols, huffWeight := &wksp.sortedSymbol, &wksp.weightList
	iSize := hufReadStats(huffWeight[:], rankVal[:], &nbSymbols, &tableLog, src, &wksp.calleeWksp)
	if iSize < 0 {
		return iSize
	}

	dtd := t.dTableDesc
	maxTableLog := uint32(dtd.maxTableLog) + 1
	targetTableLog := uint32(minInt(int(maxTableLog), hufFastTableLog))
	tableLog = hufRescaleStats(huffWeight[:], rankVal[:], nbSymbols, tableLog, targetTableLog)
	if tableLog > maxTableLog {
		return errTableLogTooLarge
	}
	dtd.tableType = 0
	dtd.tableLog = byte(tableLog)
	t.dTableDesc = dtd

	{
		var nextRankStart uint32
		const unroll = 4
		nLimit := int(nbSymbols) - unroll + 1
		for n := 0; n < int(tableLog)+1; n++ {
			curr := nextRankStart
			nextRankStart += rankVal[n]
			rankStart[n] = curr
		}
		n := 0
		for ; n < nLimit; n += unroll {
			for u := 0; u < unroll; u++ {
				w := huffWeight[n+u]
				symbols[rankStart[w]] = byte(n + u)
				rankStart[w]++
			}
		}
		for ; n < int(nbSymbols); n++ {
			w := huffWeight[n]
			symbols[rankStart[w]] = byte(n)
			rankStart[w]++
		}
	}

	symbol := int(rankVal[0])
	rank := 0
	for w := uint32(1); w < tableLog+1; w++ {
		symbolCount := int(rankVal[w])
		length := (1 << w) >> 1
		uStart := rank
		nbBits := byte(tableLog + 1 - w)
		switch length {
		case 1:
			for s := 0; s < symbolCount; s++ {
				d := uint16(symbols[symbol+s])<<8 + uint16(nbBits)
				le.PutUint16(dt[2*uStart:], d)
				uStart++
			}
		case 2:
			for s := 0; s < symbolCount; s++ {
				d := uint16(symbols[symbol+s])<<8 + uint16(nbBits)
				le.PutUint16(dt[2*uStart:], d)
				le.PutUint16(dt[2*(uStart+1):], d)
				uStart += 2
			}
		case 4:
			for s := 0; s < symbolCount; s++ {
				d4 := hufDEltX1Set4(symbols[symbol+s], nbBits)
				le.PutUint64(dt[2*uStart:], d4)
				uStart += 4
			}
		case 8:
			for s := 0; s < symbolCount; s++ {
				d4 := hufDEltX1Set4(symbols[symbol+s], nbBits)
				le.PutUint64(dt[2*uStart:], d4)
				le.PutUint64(dt[2*(uStart+4):], d4)
				uStart += 8
			}
		default:
			for s := 0; s < symbolCount; s++ {
				d4 := hufDEltX1Set4(symbols[symbol+s], nbBits)
				for u := 0; u < length; u += 16 {
					le.PutUint64(dt[2*(uStart+u):], d4)
					le.PutUint64(dt[2*(uStart+u+4):], d4)
					le.PutUint64(dt[2*(uStart+u+8):], d4)
					le.PutUint64(dt[2*(uStart+u+12):], d4)
				}
				uStart += length
			}
		}
		symbol += symbolCount
		rank += symbolCount * length
	}
	return iSize
}

type rankValCol [hufTableLogMax + 1]uint32

func hufBuildDEltX2U32(symbol, nbBits, baseSeq uint32, level int) uint32 {
	seq := symbol
	if level != 1 {
		seq = baseSeq + symbol<<8
	}
	return seq + nbBits<<16 + uint32(level)<<24
}

func hufBuildDEltX2(symbol, nbBits, baseSeq uint32, level int) [4]byte {
	var dElt [4]byte
	val := hufBuildDEltX2U32(symbol, nbBits, baseSeq, level)
	le.PutUint32(dElt[:], val)
	return dElt
}

func hufBuildDEltX2U64(symbol, nbBits uint32, baseSeq uint16, level int) uint64 {
	dElt := hufBuildDEltX2U32(symbol, nbBits, uint32(baseSeq), level)
	return uint64(dElt) + uint64(dElt)<<32
}

func hufFillDTableX2ForWeight(dTableRank []byte, sorted []byte, nbBits, tableLog uint32, baseSeq uint16, level int) {
	length := 1 << ((tableLog - nbBits) & 0x1f)
	switch length {
	case 1:
		for _, symbol := range sorted {
			dElt := hufBuildDEltX2(uint32(symbol), nbBits, uint32(baseSeq), level)
			copy(dTableRank[:4], dElt[:])
			dTableRank = dTableRank[4:]
		}
	case 2:
		for _, symbol := range sorted {
			dElt := hufBuildDEltX2(uint32(symbol), nbBits, uint32(baseSeq), level)
			copy(dTableRank[:4], dElt[:])
			copy(dTableRank[4:8], dElt[:])
			dTableRank = dTableRank[8:]
		}
	case 4:
		for _, symbol := range sorted {
			dEltX2 := hufBuildDEltX2U64(uint32(symbol), nbBits, baseSeq, level)
			le.PutUint64(dTableRank, dEltX2)
			le.PutUint64(dTableRank[8:], dEltX2)
			dTableRank = dTableRank[16:]
		}
	case 8:
		for _, symbol := range sorted {
			dEltX2 := hufBuildDEltX2U64(uint32(symbol), nbBits, baseSeq, level)
			le.PutUint64(dTableRank, dEltX2)
			le.PutUint64(dTableRank[8:], dEltX2)
			le.PutUint64(dTableRank[16:], dEltX2)
			le.PutUint64(dTableRank[24:], dEltX2)
			dTableRank = dTableRank[32:]
		}
	default:
		for _, symbol := range sorted {
			dEltX2 := hufBuildDEltX2U64(uint32(symbol), nbBits, baseSeq, level)
			dTableRankEnd := len(dTableRank) - 4*length
			for ; len(dTableRank) != dTableRankEnd; dTableRank = dTableRank[32:] {
				le.PutUint64(dTableRank, dEltX2)
				le.PutUint64(dTableRank[8:], dEltX2)
				le.PutUint64(dTableRank[16:], dEltX2)
				le.PutUint64(dTableRank[24:], dEltX2)
			}
		}
	}
}

func hufFillDTableX2Level2(dTable []byte, targetLog, consumedBits uint32, rankVal *rankValCol, minWeight, maxWeight1 int, sortedSymbols []byte, rankStart []uint32, nbBitsBaseline uint32, baseSeq uint16) {
	if minWeight > 1 {
		length := 1 << ((targetLog - consumedBits) & 0x1f)
		dEltX2 := hufBuildDEltX2U64(uint32(baseSeq), consumedBits, 0, 1)
		skipSize := int(rankVal[minWeight])
		switch length {
		case 2:
			le.PutUint64(dTable, dEltX2)
		case 4:
			le.PutUint64(dTable, dEltX2)
			le.PutUint64(dTable[8:], dEltX2)
		default:
			for i := 0; i < skipSize; i += 8 {
				le.PutUint64(dTable[4*i:], dEltX2)
				le.PutUint64(dTable[4*i+8:], dEltX2)
				le.PutUint64(dTable[4*i+16:], dEltX2)
				le.PutUint64(dTable[4*i+24:], dEltX2)
			}
		}
	}
	for w := minWeight; w < maxWeight1; w++ {
		begin, end := rankStart[w], rankStart[w+1]
		nbBits := nbBitsBaseline - uint32(w)
		totalBits := nbBits + consumedBits
		hufFillDTableX2ForWeight(dTable[4*rankVal[w]:], sortedSymbols[begin:end], totalBits, targetLog, baseSeq, 2)
	}
}

func hufFillDTableX2(dTable []byte, targetLog uint32, sortedList []byte, rankStart []uint32, rankValOrigin []rankValCol, maxWeight, nbBitsBaseline uint32) {
	rankVal := &rankValOrigin[0]
	scaleLog := int(nbBitsBaseline) - int(targetLog)
	minBits := nbBitsBaseline - maxWeight
	wEnd := int(maxWeight) + 1
	for w := 1; w < wEnd; w++ {
		begin, end := rankStart[w], rankStart[w+1]
		nbBits := nbBitsBaseline - uint32(w)
		if targetLog-nbBits >= minBits {
			start := int(rankVal[w])
			length := 1 << ((targetLog - nbBits) & 31)
			minWeight := int(nbBits) + scaleLog
			if minWeight < 1 {
				minWeight = 1
			}
			for s := begin; s < end; s++ {
				hufFillDTableX2Level2(dTable[4*start:], targetLog, nbBits, &rankValOrigin[nbBits], minWeight, wEnd, sortedList, rankStart, nbBitsBaseline, uint16(sortedList[s]))
				start += length
			}
		} else {
			hufFillDTableX2ForWeight(dTable[4*rankVal[w]:], sortedList[begin:end], nbBits, targetLog, 0, 1)
		}
	}
}

func (t *hufDTable) readDTableX2(src []byte, wksp *hufReadDTableWorkspace) int {
	var tableLog, maxW, nbSymbols uint32
	dtd := t.dTableDesc
	maxTableLog := uint32(dtd.maxTableLog)
	dt := t.table[:]
	rankVal, rankStats, rankStart0 := &wksp.rankVal, &wksp.rankStats, &wksp.rankStart0
	sortedSymbol, weightList := &wksp.sortedSymbol, &wksp.weightList
	rankStart := rankStart0[1:]
	*rankStats = [hufTableLogMax + 1]uint32{}
	*rankStart0 = [hufTableLogMax + 3]uint32{}
	if maxTableLog > hufTableLogMax {
		return errTableLogTooLarge
	}
	iSize := hufReadStats(weightList[:], rankStats[:], &nbSymbols, &tableLog, src, &wksp.calleeWksp)
	if iSize < 0 {
		return iSize
	}
	if tableLog > maxTableLog {
		return errTableLogTooLarge
	}
	if tableLog <= hufFastTableLog && maxTableLog > hufFastTableLog {
		maxTableLog = hufFastTableLog
	}
	for maxW = tableLog; rankStats[maxW] == 0; maxW-- {
	}

	var nextRankStart uint32
	for w := uint32(1); w < maxW+1; w++ {
		curr := nextRankStart
		nextRankStart += rankStats[w]
		rankStart[w] = curr
	}
	rankStart[0] = nextRankStart
	rankStart[maxW+1] = nextRankStart
	for s := uint32(0); s < nbSymbols; s++ {
		w := weightList[s]
		r := rankStart[w]
		rankStart[w]++
		sortedSymbol[r] = byte(s)
	}
	rankStart[0] = 0

	rankVal0 := &rankVal[0]
	rescale := int(maxTableLog-tableLog) - 1
	var nextRankVal uint32
	for w := uint32(1); w < maxW+1; w++ {
		curr := nextRankVal
		nextRankVal += rankStats[w] << (int(w) + rescale)
		rankVal0[w] = curr
	}
	minBits := tableLog + 1 - maxW
	for consumed := minBits; consumed < maxTableLog-minBits+1; consumed++ {
		rankValPtr := &rankVal[consumed]
		for w := uint32(1); w < maxW+1; w++ {
			rankValPtr[w] = rankVal0[w] >> consumed
		}
	}

	hufFillDTableX2(dt, maxTableLog, sortedSymbol[:], rankStart0[:], rankVal[:], maxW, tableLog+1)
	dtd.tableLog = byte(maxTableLog)
	dtd.tableType = 1
	t.dTableDesc = dtd
	return iSize
}
