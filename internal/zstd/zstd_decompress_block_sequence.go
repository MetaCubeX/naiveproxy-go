// Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/decompress/zstd_decompress_block.c in NaiveProxy v154.0.8037.49-5.

package zstd

type symbolEncodingType uint32

const (
	setBasic symbolEncodingType = iota
	setRLE
	setCompressed
	setRepeat
)

func (t *seqTable) buildSeqTableRLE(baseValue uint32, nbAddBits byte) {
	t.tableLog = 0
	t.fastMode = 0
	t.cells = t.cells[:1]
	cell := &t.cells[0]
	cell.nbBits = 0
	cell.nextState = 0
	cell.nbAdditionalBits = nbAddBits
	cell.baseValue = baseValue
}

// ZSTD_buildFSETable_body uses a single workspace for LL, OF, then ML.
type buildFSETableWorkspace struct {
	symbolNext [maxSeq + 1]uint16
	spread     [1<<maxFSELog + 8]byte
}

func (t *seqTable) buildFSETable(normalizedCounter []int16,
	baseValue []uint32, nbAdditionalBits []byte,
	tableLog uint32, wksp *buildFSETableWorkspace) {
	maxSV1 := len(normalizedCounter)
	tableSize := 1 << tableLog
	tableDecode := t.cells[:tableSize]
	symbolNext, spread := &wksp.symbolNext, &wksp.spread
	highThreshold := tableSize - 1

	t.cells = tableDecode
	t.tableLog = tableLog
	t.fastMode = 1
	largeLimit := int16(1 << (tableLog - 1))
	for s := 0; s < maxSV1; s++ {
		if normalizedCounter[s] == -1 {
			tableDecode[highThreshold].baseValue = uint32(s)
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
				tableDecode[uPosition].baseValue = uint32(spread[s+u])
			}
			position = (position + unroll*step) & tableMask
		}
	} else {
		tableMask := tableSize - 1
		step := fseTableStep(tableSize)
		position := 0
		for s := 0; s < maxSV1; s++ {
			n := int(normalizedCounter[s])
			for i := 0; i < n; i++ {
				tableDecode[position].baseValue = uint32(s)
				position = (position + step) & tableMask
				for position > highThreshold {
					position = (position + step) & tableMask
				}
			}
		}
	}
	for u := 0; u < tableSize; u++ {
		symbol := tableDecode[u].baseValue
		nextState := uint32(symbolNext[symbol])
		symbolNext[symbol]++
		tableDecode[u].nbBits = byte(tableLog - highbit32(nextState))
		tableDecode[u].nextState = uint16((nextState << tableDecode[u].nbBits) - uint32(tableSize))
		tableDecode[u].nbAdditionalBits = nbAdditionalBits[symbol]
		tableDecode[u].baseValue = baseValue[symbol]
	}
}

func buildSeqTable(dTableSpace *seqTable, dTablePtr **seqTable,
	typ symbolEncodingType, max, maxLog uint32, src []byte,
	baseValue []uint32, nbAdditionalBits []byte,
	defaultTable *seqTable, flagRepeatTable bool, wksp *buildFSETableWorkspace) int {
	switch typ {
	case setRLE:
		if len(src) == 0 {
			return errSrcSizeWrong
		}
		if uint32(src[0]) > max {
			return errCorruption
		}
		symbol := uint32(src[0])
		baseline := baseValue[symbol]
		nbBits := nbAdditionalBits[symbol]
		dTableSpace.buildSeqTableRLE(baseline, nbBits)
		*dTablePtr = dTableSpace
		return 1
	case setBasic:
		*dTablePtr = defaultTable
		return 0
	case setRepeat:
		if !flagRepeatTable {
			return errCorruption
		}
		// Keep the current DTablePtr. The client has no cold DDict to prefetch.
		return 0
	case setCompressed:
		var tableLog uint32
		var norm [maxSeq + 1]int16
		headerSize := fseReadNCount(norm[:], &max, &tableLog, src)
		if headerSize < 0 {
			return errCorruption
		}
		if tableLog > maxLog {
			return errCorruption
		}
		dTableSpace.buildFSETable(norm[:max+1], baseValue, nbAdditionalBits, tableLog, wksp)
		*dTablePtr = dTableSpace
		return headerSize
	default:
		return errGeneric
	}
}

func (dctx *DStream) decodeSeqHeaders(nbSeqPtr *int, src []byte) int {
	istart, iend := 0, len(src)
	ip := istart
	if len(src) < minSequencesSize {
		return errSrcSizeWrong
	}

	// A zero sequence count must end the section before the FSE descriptors.
	nbSeq := int(src[ip])
	ip++
	if nbSeq > 0x7f {
		if nbSeq == 0xff {
			if ip+2 > iend {
				return errSrcSizeWrong
			}
			nbSeq = int(le.Uint16(src[ip:])) + longNbSeq
			ip += 2
		} else {
			if ip >= iend {
				return errSrcSizeWrong
			}
			nbSeq = ((nbSeq - 0x80) << 8) + int(src[ip])
			ip++
		}
	}
	*nbSeqPtr = nbSeq
	if nbSeq == 0 {
		if ip != iend {
			return errCorruption
		}
		return ip - istart
	}

	if ip+1 > iend {
		return errSrcSizeWrong
	}
	if src[ip]&3 != 0 {
		return errCorruption
	}
	// Build LL, OF and ML in order. A later error leaves earlier tables installed.
	llType := symbolEncodingType(src[ip] >> 6)
	ofType := symbolEncodingType((src[ip] >> 4) & 3)
	mlType := symbolEncodingType((src[ip] >> 2) & 3)
	ip++

	llhSize := buildSeqTable(&dctx.entropy.llTable, &dctx.llTptr,
		llType, maxLL, llFSELog, src[ip:iend],
		llBase[:], llBits[:], &llDefaultDTable, dctx.fseEntropy, &dctx.workspace.seq)
	if llhSize < 0 {
		return errCorruption
	}
	ip += llhSize

	ofhSize := buildSeqTable(&dctx.entropy.ofTable, &dctx.ofTptr,
		ofType, maxOff, offFSELog, src[ip:iend],
		ofBase[:], ofBits[:], &ofDefaultDTable, dctx.fseEntropy, &dctx.workspace.seq)
	if ofhSize < 0 {
		return errCorruption
	}
	ip += ofhSize

	mlhSize := buildSeqTable(&dctx.entropy.mlTable, &dctx.mlTptr,
		mlType, maxML, mlFSELog, src[ip:iend],
		mlBase[:], mlBits[:], &mlDefaultDTable, dctx.fseEntropy, &dctx.workspace.seq)
	if mlhSize < 0 {
		return errCorruption
	}
	ip += mlhSize
	return ip - istart
}

const streamAccumulatorMin64 = 57

type sequence struct {
	litLength, matchLength int
	offset                 uint64
}

type fseState struct {
	state uint64
	table []seqSymbol
}

type sequenceState struct {
	dStream                     bitDStream
	stateLL, stateOffb, stateML fseState
	prevOffset                  [repNum]uint64
}

func (s *fseState) init(br *bitDStream, t *seqTable) {
	s.state = br.readBits(t.tableLog)
	br.reload()
	s.table = t.cells
}

func (s *fseState) updateWithDInfo(bitD *bitDStream, nextState uint16, nbBits uint32) {
	lowBits := bitD.readBits(nbBits)
	s.state = uint64(nextState) + lowBits
}

// Use the __aarch64__ path on every host. bitDStream always has a 64-bit
// accumulator, including on 32-bit Go targets.
func (s *sequenceState) decodeSequence(isLastSeq bool) sequence {
	var seq sequence
	prevOffset0 := s.prevOffset[0]
	prevOffset1 := s.prevOffset[1]
	prevOffset2 := s.prevOffset[2]
	llDInfo := s.stateLL.table[s.stateLL.state]
	mlDInfo := s.stateML.table[s.stateML.state]
	ofDInfo := s.stateOffb.table[s.stateOffb.state]
	seq.matchLength = int(mlDInfo.baseValue)
	seq.litLength = int(llDInfo.baseValue)

	ofBase := ofDInfo.baseValue
	llBits := llDInfo.nbAdditionalBits
	mlBits := mlDInfo.nbAdditionalBits
	ofBits := ofDInfo.nbAdditionalBits
	totalBits := llBits + mlBits + ofBits
	llNext := llDInfo.nextState
	mlNext := mlDInfo.nextState
	ofNext := ofDInfo.nextState
	llnbBits := uint32(llDInfo.nbBits)
	mlnbBits := uint32(mlDInfo.nbBits)
	ofnbBits := uint32(ofDInfo.nbBits)

	var offset uint64
	if ofBits > 1 {
		offset = uint64(ofBase) + s.dStream.readBitsFast(uint32(ofBits))
		prevOffset2 = prevOffset1
		prevOffset1 = prevOffset0
		prevOffset0 = offset
	} else {
		ll0 := llDInfo.baseValue == 0
		if ofBits == 0 {
			if ll0 {
				offset = prevOffset1
				prevOffset1 = prevOffset0
				prevOffset0 = offset
			} else {
				offset = prevOffset0
			}
		} else {
			offset = uint64(ofBase) + s.dStream.readBitsFast(1)
			if ll0 {
				offset++
			}
			var temp uint64
			if offset == 1 {
				temp = prevOffset1
			} else if offset == 3 {
				temp = prevOffset0 - 1
			} else if offset >= 2 {
				temp = prevOffset2
			} else {
				temp = prevOffset0
			}
			if temp == 0 {
				temp--
			}
			if offset != 1 {
				prevOffset2 = prevOffset1
			}
			prevOffset1 = prevOffset0
			offset = temp
			prevOffset0 = offset
		}
	}
	seq.offset = offset

	if mlBits > 0 {
		seq.matchLength += int(s.dStream.readBitsFast(uint32(mlBits)))
	}
	if totalBits >= streamAccumulatorMin64-(llFSELog+mlFSELog+offFSELog) {
		s.dStream.reload()
	}
	if llBits > 0 {
		seq.litLength += int(s.dStream.readBitsFast(uint32(llBits)))
	}
	if !isLastSeq {
		s.stateLL.updateWithDInfo(&s.dStream, llNext, llnbBits)
		s.stateML.updateWithDInfo(&s.dStream, mlNext, mlnbBits)
		s.stateOffb.updateWithDInfo(&s.dStream, ofNext, ofnbBits)
		s.dStream.reload()
	}
	s.prevOffset[0] = prevOffset0
	s.prevOffset[1] = prevOffset1
	s.prevOffset[2] = prevOffset2
	return seq
}
