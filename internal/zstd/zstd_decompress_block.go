// Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/decompress/zstd_decompress_block.c in NaiveProxy v154.0.8037.49-5.

package zstd

// An offset may refer to the prefix in the current output buffer, the tail
// from a previous wrap, or a match spanning the boundary between them.
type sequenceOutput struct {
	dctx       *DStream
	buf        []byte
	start, pos int
	litPtr     []byte // Remainder up to litEnd or litBufferEnd for this pass.
}

// ZSTD_decompressSequences_bodySplitLitBuffer
func (o *sequenceOutput) decompressSequencesSplitLitBuffer(seqStart []byte, nbSeq int) int {
	dctx := o.dctx
	o.litPtr = dctx.litPtr
	litBufferEnd := o.start + dctx.litBufferStart + len(dctx.litBuffer)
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
			if seq.litLength > len(o.litPtr) {
				break
			}
			litPtr := litBufferEnd - len(o.litPtr)
			oneSeqSize := o.execSequenceSplitLitBuffer(litPtr+seq.litLength-wildCopyOverlength, seq)
			if oneSeqSize < 0 {
				return oneSeqSize
			}
			o.pos += oneSeqSize
		}

		if nbSeq > 0 {
			leftoverLit := len(o.litPtr)
			if leftoverLit != 0 {
				if leftoverLit > len(o.buf)-o.pos {
					return errDstSizeTooSmall
				}
				safeCopyDstBeforeSrc(o.buf, o.pos, litBufferEnd-leftoverLit, leftoverLit)
				seq.litLength -= leftoverLit
				o.pos += leftoverLit
			}
			o.litPtr = dctx.litExtraBuffer[:litBufferExtraSize]
			dctx.litBufferLocation = notInDst
			oneSeqSize := o.execSequence(seq)
			if oneSeqSize < 0 {
				return oneSeqSize
			}
			o.pos += oneSeqSize
			nbSeq--

			if nbSeq > 0 {
				for ; nbSeq != 0; nbSeq-- {
					seq := seqState.decodeSequence(nbSeq == 1)
					oneSeqSize := o.execSequence(seq)
					if oneSeqSize < 0 {
						return oneSeqSize
					}
					o.pos += oneSeqSize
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
		lastLLSize := len(o.litPtr)
		if lastLLSize > len(o.buf)-o.pos {
			return errDstSizeTooSmall
		}
		copy(o.buf[o.pos:], o.litPtr)
		o.pos += lastLLSize
		o.litPtr = dctx.litExtraBuffer[:litBufferExtraSize]
		dctx.litBufferLocation = notInDst
	}
	lastLLSize := len(o.litPtr)
	if lastLLSize > len(o.buf)-o.pos {
		return errDstSizeTooSmall
	}
	copy(o.buf[o.pos:], o.litPtr)
	o.pos += lastLLSize
	return o.pos - o.start
}

// ZSTD_decompressSequences_body
func (o *sequenceOutput) decompressSequences(seqStart []byte, nbSeq int) int {
	dctx := o.dctx
	if dctx.litBufferLocation != notInDst {
		o.buf = o.buf[:o.start+dctx.litBufferStart]
	}
	o.litPtr = dctx.litPtr[:dctx.litSize]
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
			oneSeqSize := o.execSequence(seq)
			if oneSeqSize < 0 {
				return oneSeqSize
			}
			o.pos += oneSeqSize
		}
		if !seqState.dStream.end() {
			return errCorruption
		}
		for i := range dctx.entropy.rep {
			dctx.entropy.rep[i] = uint32(seqState.prevOffset[i])
		}
	}
	lastLLSize := len(o.litPtr)
	if lastLLSize > len(o.buf)-o.pos {
		return errDstSizeTooSmall
	}
	copy(o.buf[o.pos:], o.litPtr)
	o.pos += lastLLSize
	return o.pos - o.start
}

// ZSTD_decompressSequencesLong_body keeps eight decoded sequences ahead
// of execution. The PREFETCH_L1 hints have no portable Go equivalent.
func (o *sequenceOutput) decompressSequencesLong(seqStart []byte, nbSeq int) int {
	dctx := o.dctx
	if dctx.litBufferLocation == inDst {
		o.buf = o.buf[:o.start+dctx.litBufferStart]
	}
	o.litPtr = dctx.litPtr
	litBufferEnd := o.start + dctx.litBufferStart + len(dctx.litBuffer)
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
			seq := sequences[(seqNb-advancedSeqs)&storedSeqsMask]
			if dctx.litBufferLocation == split && seq.litLength > len(o.litPtr) {
				leftoverLit := len(o.litPtr)
				if leftoverLit != 0 {
					if leftoverLit > len(o.buf)-o.pos {
						return errDstSizeTooSmall
					}
					safeCopyDstBeforeSrc(o.buf, o.pos, litBufferEnd-leftoverLit, leftoverLit)
					seq.litLength -= leftoverLit
					o.pos += leftoverLit
				}
				o.litPtr = dctx.litExtraBuffer[:litBufferExtraSize]
				dctx.litBufferLocation = notInDst
				oneSeqSize := o.execSequence(seq)
				if oneSeqSize < 0 {
					return oneSeqSize
				}
				sequences[seqNb&storedSeqsMask] = next
				o.pos += oneSeqSize
			} else {
				var oneSeqSize int
				if dctx.litBufferLocation == split {
					litPtr := litBufferEnd - len(o.litPtr)
					oneSeqSize = o.execSequenceSplitLitBuffer(litPtr+seq.litLength-wildCopyOverlength, seq)
				} else {
					oneSeqSize = o.execSequence(seq)
				}
				if oneSeqSize < 0 {
					return oneSeqSize
				}
				sequences[seqNb&storedSeqsMask] = next
				o.pos += oneSeqSize
			}
		}
		if !seqState.dStream.end() {
			return errCorruption
		}
		seqNb -= seqAdvance
		for ; seqNb < nbSeq; seqNb++ {
			seq := sequences[seqNb&storedSeqsMask]
			if dctx.litBufferLocation == split && seq.litLength > len(o.litPtr) {
				leftoverLit := len(o.litPtr)
				if leftoverLit != 0 {
					if leftoverLit > len(o.buf)-o.pos {
						return errDstSizeTooSmall
					}
					safeCopyDstBeforeSrc(o.buf, o.pos, litBufferEnd-leftoverLit, leftoverLit)
					seq.litLength -= leftoverLit
					o.pos += leftoverLit
				}
				o.litPtr = dctx.litExtraBuffer[:litBufferExtraSize]
				dctx.litBufferLocation = notInDst
				oneSeqSize := o.execSequence(seq)
				if oneSeqSize < 0 {
					return oneSeqSize
				}
				o.pos += oneSeqSize
			} else {
				var oneSeqSize int
				if dctx.litBufferLocation == split {
					litPtr := litBufferEnd - len(o.litPtr)
					oneSeqSize = o.execSequenceSplitLitBuffer(litPtr+seq.litLength-wildCopyOverlength, seq)
				} else {
					oneSeqSize = o.execSequence(seq)
				}
				if oneSeqSize < 0 {
					return oneSeqSize
				}
				o.pos += oneSeqSize
			}
		}
		for i := range dctx.entropy.rep {
			dctx.entropy.rep[i] = uint32(seqState.prevOffset[i])
		}
	}

	if dctx.litBufferLocation == split {
		lastLLSize := len(o.litPtr)
		if lastLLSize > len(o.buf)-o.pos {
			return errDstSizeTooSmall
		}
		copy(o.buf[o.pos:], o.litPtr)
		o.pos += lastLLSize
		o.litPtr = dctx.litExtraBuffer[:litBufferExtraSize]
	}
	lastLLSize := len(o.litPtr)
	if lastLLSize > len(o.buf)-o.pos {
		return errDstSizeTooSmall
	}
	copy(o.buf[o.pos:], o.litPtr)
	o.pos += lastLLSize
	return o.pos - o.start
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
	output := sequenceOutput{dctx: dctx, buf: dst, start: start, pos: start}
	if usePrefetchDecoder {
		return output.decompressSequencesLong(ip, nbSeq)
	}
	if dctx.litBufferLocation == split {
		return output.decompressSequencesSplitLitBuffer(ip, nbSeq)
	}
	return output.decompressSequences(ip, nbSeq)
}

// The buffered decoder uses one output allocation per frame. The end of the
// previous prefix becomes the dictionary when the write position wraps.
func (dctx *DStream) checkContinuity(dst []byte, start int) {
	if start != dctx.previousDstEnd && start < len(dst) {
		dctx.history = dst[:dctx.previousDstEnd]
		dctx.previousDstEnd = start
	}
}
