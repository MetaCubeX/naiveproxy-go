// Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/decompress/zstd_decompress_block.c in NaiveProxy v154.0.8037.49-5.

package zstd

// ZSTD_decompressSequences_bodySplitLitBuffer. While the literals are
// split, litPtr is an offset in dst so that the two positions can be
// compared directly. Crossing the split rebases it in litExtraBuffer.
func (dctx *DStream) decompressSequencesSplitLitBuffer(dst []byte, ostart int, seqStart []byte, nbSeq int) int {
	oend := len(dst)
	op := ostart
	litPtr := ostart + dctx.litBufferStart
	litBufferEnd := dst[:litPtr+len(dctx.litPtr)]
	history := dctx.history

	if nbSeq != 0 {
		var seqState sequenceState
		dctx.fseEntropy = true
		for i := range dctx.entropy.rep {
			seqState.prevOffset[i] = uint64(dctx.entropy.rep[i])
		}
		if seqState.dStream.init(seqStart) < 0 {
			return errCorruption
		}
		seqState.stateLL.init(&seqState.dStream, dctx.llTptr)
		seqState.stateOffb.init(&seqState.dStream, dctx.ofTptr)
		seqState.stateML.init(&seqState.dStream, dctx.mlTptr)

		var seq sequence
		for ; nbSeq != 0; nbSeq-- {
			seq = seqState.decodeSequence(nbSeq == 1)
			if seq.litLength > len(litBufferEnd)-litPtr {
				break
			}
			oneSeqSize := execSequenceSplitLitBuffer(dst, op, litPtr+seq.litLength-wildCopyOverlength, seq, &litPtr, litBufferEnd, history)
			if oneSeqSize < 0 {
				return oneSeqSize
			}
			op += oneSeqSize
		}

		if nbSeq > 0 {
			leftoverLit := len(litBufferEnd) - litPtr
			if leftoverLit != 0 {
				if leftoverLit > oend-op {
					return errDstSizeTooSmall
				}
				safeCopyDstBeforeSrc(dst, op, litPtr, leftoverLit)
				seq.litLength -= leftoverLit
				op += leftoverLit
			}
			litPtr = 0
			litBufferEnd = dctx.litExtraBuffer[:litBufferExtraSize]
			dctx.litBufferLocation = notInDst
			oneSeqSize := execSequence(dst, op, seq, &litPtr, litBufferEnd, history)
			if oneSeqSize < 0 {
				return oneSeqSize
			}
			op += oneSeqSize
			nbSeq--

			if nbSeq > 0 {
				for ; nbSeq != 0; nbSeq-- {
					seq := seqState.decodeSequence(nbSeq == 1)
					oneSeqSize := execSequence(dst, op, seq, &litPtr, litBufferEnd, history)
					if oneSeqSize < 0 {
						return oneSeqSize
					}
					op += oneSeqSize
				}
			}
		}
		if nbSeq != 0 {
			return errCorruption
		}
		if !seqState.dStream.end() {
			return errCorruption
		}
		for i := range dctx.entropy.rep {
			dctx.entropy.rep[i] = uint32(seqState.prevOffset[i])
		}
	}

	if dctx.litBufferLocation == split {
		lastLLSize := len(litBufferEnd) - litPtr
		if lastLLSize > oend-op {
			return errDstSizeTooSmall
		}
		copy(dst[op:oend], litBufferEnd[litPtr:])
		op += lastLLSize
		litPtr = 0
		litBufferEnd = dctx.litExtraBuffer[:litBufferExtraSize]
		dctx.litBufferLocation = notInDst
	}
	lastLLSize := len(litBufferEnd) - litPtr
	if lastLLSize > oend-op {
		return errDstSizeTooSmall
	}
	copy(dst[op:oend], litBufferEnd[litPtr:])
	op += lastLLSize
	return op - ostart
}

// ZSTD_decompressSequences_body
func (dctx *DStream) decompressSequences(dst []byte, ostart int, seqStart []byte, nbSeq int) int {
	oend := len(dst)
	if dctx.litBufferLocation != notInDst {
		oend = ostart + dctx.litBufferStart
	}
	op := ostart
	litPtr := 0
	litEnd := dctx.litPtr[:dctx.litSize]
	history := dctx.history

	if nbSeq != 0 {
		var seqState sequenceState
		dctx.fseEntropy = true
		for i := range dctx.entropy.rep {
			seqState.prevOffset[i] = uint64(dctx.entropy.rep[i])
		}
		if seqState.dStream.init(seqStart) < 0 {
			return errCorruption
		}
		seqState.stateLL.init(&seqState.dStream, dctx.llTptr)
		seqState.stateOffb.init(&seqState.dStream, dctx.ofTptr)
		seqState.stateML.init(&seqState.dStream, dctx.mlTptr)

		for ; nbSeq != 0; nbSeq-- {
			seq := seqState.decodeSequence(nbSeq == 1)
			oneSeqSize := execSequence(dst[:oend], op, seq, &litPtr, litEnd, history)
			if oneSeqSize < 0 {
				return oneSeqSize
			}
			op += oneSeqSize
		}
		if !seqState.dStream.end() {
			return errCorruption
		}
		for i := range dctx.entropy.rep {
			dctx.entropy.rep[i] = uint32(seqState.prevOffset[i])
		}
	}
	lastLLSize := len(litEnd) - litPtr
	if lastLLSize > oend-op {
		return errDstSizeTooSmall
	}
	copy(dst[op:oend], litEnd[litPtr:])
	op += lastLLSize
	return op - ostart
}

// ZSTD_decompressSequencesLong_body keeps eight decoded sequences ahead
// of execution. The PREFETCH_L1 hints have no portable Go equivalent.
func (dctx *DStream) decompressSequencesLong(dst []byte, ostart int, seqStart []byte, nbSeq int) int {
	oend := len(dst)
	if dctx.litBufferLocation == inDst {
		oend = ostart + dctx.litBufferStart
	}
	op := ostart
	litPtr := 0
	litBufferEnd := dctx.litPtr
	if dctx.litBufferLocation == split {
		litPtr = ostart + dctx.litBufferStart
		litBufferEnd = dst[:litPtr+len(dctx.litPtr)]
	}
	history := dctx.history

	if nbSeq != 0 {
		const storedSeqs = 8
		const storedSeqsMask = storedSeqs - 1
		const advancedSeqs = storedSeqs
		var sequences [storedSeqs]sequence
		seqAdvance := minInt(nbSeq, advancedSeqs)
		var seqState sequenceState
		dctx.fseEntropy = true
		for i := range dctx.entropy.rep {
			seqState.prevOffset[i] = uint64(dctx.entropy.rep[i])
		}
		if seqState.dStream.init(seqStart) < 0 {
			return errCorruption
		}
		seqState.stateLL.init(&seqState.dStream, dctx.llTptr)
		seqState.stateOffb.init(&seqState.dStream, dctx.ofTptr)
		seqState.stateML.init(&seqState.dStream, dctx.mlTptr)

		seqNb := 0
		for ; seqNb < seqAdvance; seqNb++ {
			sequences[seqNb] = seqState.decodeSequence(seqNb == nbSeq-1)
		}
		for ; seqNb < nbSeq; seqNb++ {
			next := seqState.decodeSequence(seqNb == nbSeq-1)
			// Consume the old slot before storing the next sequence. Crossing
			// the split adjusts this slot's remaining literal count in place.
			seq := &sequences[(seqNb-advancedSeqs)&storedSeqsMask]
			if dctx.litBufferLocation == split && seq.litLength > len(litBufferEnd)-litPtr {
				leftoverLit := len(litBufferEnd) - litPtr
				if leftoverLit != 0 {
					if leftoverLit > oend-op {
						return errDstSizeTooSmall
					}
					safeCopyDstBeforeSrc(dst, op, litPtr, leftoverLit)
					seq.litLength -= leftoverLit
					op += leftoverLit
				}
				litPtr = 0
				litBufferEnd = dctx.litExtraBuffer[:litBufferExtraSize]
				dctx.litBufferLocation = notInDst
				oneSeqSize := execSequence(dst[:oend], op, *seq, &litPtr, litBufferEnd, history)
				if oneSeqSize < 0 {
					return oneSeqSize
				}
				sequences[seqNb&storedSeqsMask] = next
				op += oneSeqSize
			} else {
				var oneSeqSize int
				if dctx.litBufferLocation == split {
					oneSeqSize = execSequenceSplitLitBuffer(dst, op, litPtr+seq.litLength-wildCopyOverlength, *seq, &litPtr, litBufferEnd, history)
				} else {
					oneSeqSize = execSequence(dst[:oend], op, *seq, &litPtr, litBufferEnd, history)
				}
				if oneSeqSize < 0 {
					return oneSeqSize
				}
				sequences[seqNb&storedSeqsMask] = next
				op += oneSeqSize
			}
		}
		if !seqState.dStream.end() {
			return errCorruption
		}
		seqNb -= seqAdvance
		for ; seqNb < nbSeq; seqNb++ {
			seq := &sequences[seqNb&storedSeqsMask]
			if dctx.litBufferLocation == split && seq.litLength > len(litBufferEnd)-litPtr {
				leftoverLit := len(litBufferEnd) - litPtr
				if leftoverLit != 0 {
					if leftoverLit > oend-op {
						return errDstSizeTooSmall
					}
					safeCopyDstBeforeSrc(dst, op, litPtr, leftoverLit)
					seq.litLength -= leftoverLit
					op += leftoverLit
				}
				litPtr = 0
				litBufferEnd = dctx.litExtraBuffer[:litBufferExtraSize]
				dctx.litBufferLocation = notInDst
				oneSeqSize := execSequence(dst[:oend], op, *seq, &litPtr, litBufferEnd, history)
				if oneSeqSize < 0 {
					return oneSeqSize
				}
				op += oneSeqSize
			} else {
				var oneSeqSize int
				if dctx.litBufferLocation == split {
					oneSeqSize = execSequenceSplitLitBuffer(dst, op, litPtr+seq.litLength-wildCopyOverlength, *seq, &litPtr, litBufferEnd, history)
				} else {
					oneSeqSize = execSequence(dst[:oend], op, *seq, &litPtr, litBufferEnd, history)
				}
				if oneSeqSize < 0 {
					return oneSeqSize
				}
				op += oneSeqSize
			}
		}
		for i := range dctx.entropy.rep {
			dctx.entropy.rep[i] = uint32(seqState.prevOffset[i])
		}
	}

	if dctx.litBufferLocation == split {
		lastLLSize := len(litBufferEnd) - litPtr
		if lastLLSize > oend-op {
			return errDstSizeTooSmall
		}
		copy(dst[op:oend], litBufferEnd[litPtr:])
		op += lastLLSize
		litPtr = 0
		litBufferEnd = dctx.litExtraBuffer[:litBufferExtraSize]
	}
	lastLLSize := len(litBufferEnd) - litPtr
	if lastLLSize > oend-op {
		return errDstSizeTooSmall
	}
	copy(dst[op:oend], litBufferEnd[litPtr:])
	op += lastLLSize
	return op - ostart
}

type offsetInfo struct {
	longOffsetShare     uint32
	maxNbAdditionalBits uint32
}

func getOffsetInfo(offTable *seqTable, nbSeq int) offsetInfo {
	var info offsetInfo
	if nbSeq != 0 {
		tableLog := offTable.tableLog
		table := offTable.cells
		max := 1 << tableLog
		for u := 0; u < max; u++ {
			if uint32(table[u].nbAdditionalBits) > info.maxNbAdditionalBits {
				info.maxNbAdditionalBits = uint32(table[u].nbAdditionalBits)
			}
			if table[u].nbAdditionalBits > 22 {
				info.longOffsetShare++
			}
		}
		info.longOffsetShare <<= offFSELog - tableLog
	}
	return info
}

func (dctx *DStream) decompressBlockInternal(dst []byte, start int, src []byte, streaming bool) int {
	if len(src) > dctx.blockSizeMax() {
		return errSrcSizeWrong
	}
	// Do not retain the caller's source or destination after the block.
	defer func() { dctx.litBuffer = nil; dctx.litPtr = nil }()
	litCSize := dctx.decodeLiteralsBlock(src, dst[start:], streaming)
	if litCSize < 0 {
		return litCSize
	}
	ip := src[litCSize:]
	blockSizeMax := minInt(len(dst)-start, dctx.blockSizeMax())

	totalHistorySize := start + blockSizeMax + len(dctx.history)
	// The client has no cold dictionary. On the upstream 64-bit path
	// isLongOffset is always false, even on a 32-bit Go host.
	usePrefetchDecoder := false
	var nbSeq int
	seqHSize := dctx.decodeSeqHeaders(&nbSeq, ip)
	if seqHSize < 0 {
		return seqHSize
	}
	ip = ip[seqHSize:]
	if start == len(dst) && nbSeq > 0 {
		return errDstSizeTooSmall
	}
	if totalHistorySize > 1<<24 && nbSeq > 8 {
		info := getOffsetInfo(dctx.ofTptr, nbSeq)
		const minShare = 7
		usePrefetchDecoder = info.longOffsetShare >= minShare
	}
	if usePrefetchDecoder {
		return dctx.decompressSequencesLong(dst, start, ip, nbSeq)
	}
	if dctx.litBufferLocation == split {
		return dctx.decompressSequencesSplitLitBuffer(dst, start, ip, nbSeq)
	}
	return dctx.decompressSequences(dst, start, ip, nbSeq)
}

// The buffered decoder uses one output allocation per frame. The end of the
// previous prefix becomes the dictionary when the write position wraps.
func (dctx *DStream) checkContinuity(dst []byte, start int) {
	if start != dctx.previousDstEnd && start < len(dst) {
		dctx.history = dst[:dctx.previousDstEnd]
		dctx.previousDstEnd = start
	}
}
