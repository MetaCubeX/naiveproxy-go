// Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/decompress/zstd_decompress_block.c in NaiveProxy v154.0.8037.49-5.

package zstd

func overlapCopy8(buf []byte, op, ip, offset int) (int, int) {
	if offset < 8 {
		sub2 := dec64table[offset]
		buf[op] = buf[ip]
		buf[op+1] = buf[ip+1]
		buf[op+2] = buf[ip+2]
		buf[op+3] = buf[ip+3]
		ip += int(dec32table[offset])
		copy(buf[op+4:op+8], buf[ip:ip+4])
		ip -= int(sub2)
	} else {
		copy(buf[op:op+8], buf[ip:ip+8])
	}
	ip += 8
	op += 8
	return op, ip
}

// oendW is the last position where a wild copy can start. For matches
// both positions are relative to the start of the same output buffer.
func safeCopy(dst []byte, op, oendW int, src []byte, ip, length int, ovType overlap) {
	diff := op - ip
	oend := op + length
	if length < 8 {
		for op < oend {
			dst[op] = src[ip]
			op++
			ip++
		}
		return
	}
	if ovType == overlapSrcBeforeDst {
		op, ip = overlapCopy8(dst, op, ip, diff)
		length -= 8
	}
	if oend <= oendW {
		wildCopy(dst[op:], src[ip:], length, ovType, op-ip)
		return
	}
	if op <= oendW {
		wildCopy(dst[op:], src[ip:], oendW-op, ovType, op-ip)
		ip += oendW - op
		op = oendW
	}
	for op < oend {
		dst[op] = src[ip]
		op++
		ip++
	}
}

func safeCopyDstBeforeSrc(buf []byte, op, ip, length int) {
	diff := op - ip
	oend := op + length
	if length < 8 || diff > -8 {
		for op < oend {
			buf[op] = buf[ip]
			op++
			ip++
		}
		return
	}
	if op <= oend-wildCopyOverlength && diff < -wildCopyVecLen {
		wildCopy(buf[op:], buf[ip:], oend-wildCopyOverlength-op, noOverlap, diff)
		ip += oend - wildCopyOverlength - op
		op = oend - wildCopyOverlength
	}
	for op < oend {
		buf[op] = buf[ip]
		op++
		ip++
	}
}

// The prefix starts at offset zero. Negative match offsets refer to the
// previous wrap, represented in Go by dctx.history. A literal slice ends
// at litLimit and retains WILDCOPY_OVERLENGTH bytes in its capacity.
func (o *sequenceOutput) execSequenceEnd(seq sequence) int {
	op := o.pos
	oLitEnd := op + seq.litLength
	sequenceLength := seq.litLength + seq.matchLength
	oendW := len(o.buf) - wildCopyOverlength
	match := oLitEnd - int(seq.offset)

	if sequenceLength > len(o.buf)-op {
		return errDstSizeTooSmall
	}
	if seq.litLength > len(o.litPtr) {
		return errCorruption
	}
	safeCopy(o.buf, op, oendW, o.litPtr[:len(o.litPtr)+wildCopyOverlength], 0, seq.litLength, noOverlap)
	op = oLitEnd
	o.litPtr = o.litPtr[seq.litLength:]

	if seq.offset > uint64(oLitEnd) {
		dictEnd := len(o.dctx.history)
		if seq.offset > uint64(oLitEnd)+uint64(dictEnd) {
			return errCorruption
		}
		match = dictEnd + match
		if seq.matchLength <= dictEnd-match {
			copy(o.buf[oLitEnd:oLitEnd+seq.matchLength], o.dctx.history[match:])
			return sequenceLength
		}
		length1 := dictEnd - match
		copy(o.buf[oLitEnd:oLitEnd+length1], o.dctx.history[match:])
		op = oLitEnd + length1
		seq.matchLength -= length1
		match = 0
	}
	safeCopy(o.buf, op, oendW, o.buf, match, seq.matchLength, overlapSrcBeforeDst)
	return sequenceLength
}

func (o *sequenceOutput) execSequenceEndSplitLitBuffer(oendW int, seq sequence) int {
	op := o.pos
	oLitEnd := op + seq.litLength
	sequenceLength := seq.litLength + seq.matchLength
	litPtr := o.start + o.dctx.litBufferStart + len(o.dctx.litBuffer) - len(o.litPtr)
	match := oLitEnd - int(seq.offset)

	if sequenceLength > len(o.buf)-op {
		return errDstSizeTooSmall
	}
	if seq.litLength > len(o.litPtr) {
		return errCorruption
	}
	if op > litPtr && op < litPtr+seq.litLength {
		return errDstSizeTooSmall
	}
	safeCopyDstBeforeSrc(o.buf, op, litPtr, seq.litLength)
	op = oLitEnd
	o.litPtr = o.litPtr[seq.litLength:]

	if seq.offset > uint64(oLitEnd) {
		dictEnd := len(o.dctx.history)
		if seq.offset > uint64(oLitEnd)+uint64(dictEnd) {
			return errCorruption
		}
		match = dictEnd + match
		if seq.matchLength <= dictEnd-match {
			copy(o.buf[oLitEnd:oLitEnd+seq.matchLength], o.dctx.history[match:])
			return sequenceLength
		}
		length1 := dictEnd - match
		copy(o.buf[oLitEnd:oLitEnd+length1], o.dctx.history[match:])
		op = oLitEnd + length1
		seq.matchLength -= length1
		match = 0
	}
	safeCopy(o.buf, op, oendW, o.buf, match, seq.matchLength, overlapSrcBeforeDst)
	return sequenceLength
}

func (o *sequenceOutput) execSequence(seq sequence) int {
	op := o.pos
	oLitEnd := op + seq.litLength
	sequenceLength := seq.litLength + seq.matchLength
	oMatchEnd := op + sequenceLength
	oendW := len(o.buf) - wildCopyOverlength
	match := oLitEnd - int(seq.offset)

	if seq.litLength > len(o.litPtr) || oMatchEnd > oendW || oMatchEnd < op {
		return o.execSequenceEnd(seq)
	}
	copy(o.buf[op:op+16], o.litPtr[:16])
	if seq.litLength > 16 {
		wildCopy(o.buf[op+16:], o.litPtr[16:len(o.litPtr)+wildCopyOverlength], seq.litLength-16, noOverlap, 0)
	}
	op = oLitEnd
	o.litPtr = o.litPtr[seq.litLength:]

	if seq.offset > uint64(oLitEnd) {
		dictEnd := len(o.dctx.history)
		if seq.offset > uint64(oLitEnd)+uint64(dictEnd) {
			return errCorruption
		}
		match = dictEnd + match
		if seq.matchLength <= dictEnd-match {
			copy(o.buf[oLitEnd:oLitEnd+seq.matchLength], o.dctx.history[match:])
			return sequenceLength
		}
		length1 := dictEnd - match
		copy(o.buf[oLitEnd:oLitEnd+length1], o.dctx.history[match:])
		op = oLitEnd + length1
		seq.matchLength -= length1
		match = 0
	}
	if seq.offset >= wildCopyVecLen {
		wildCopy(o.buf[op:], o.buf[match:], seq.matchLength, noOverlap, op-match)
		return sequenceLength
	}
	op, match = overlapCopy8(o.buf, op, match, int(seq.offset))
	if seq.matchLength > 8 {
		wildCopy(o.buf[op:], o.buf[match:], seq.matchLength-8, overlapSrcBeforeDst, op-match)
	}
	return sequenceLength
}

func (o *sequenceOutput) execSequenceSplitLitBuffer(oendW int, seq sequence) int {
	op := o.pos
	oLitEnd := op + seq.litLength
	sequenceLength := seq.litLength + seq.matchLength
	oMatchEnd := op + sequenceLength
	match := oLitEnd - int(seq.offset)

	if seq.litLength > len(o.litPtr) || oMatchEnd > oendW || oMatchEnd < op {
		return o.execSequenceEndSplitLitBuffer(oendW, seq)
	}
	copy(o.buf[op:op+16], o.litPtr[:16])
	if seq.litLength > 16 {
		wildCopy(o.buf[op+16:], o.litPtr[16:len(o.litPtr)+wildCopyOverlength], seq.litLength-16, noOverlap, 0)
	}
	op = oLitEnd
	o.litPtr = o.litPtr[seq.litLength:]

	if seq.offset > uint64(oLitEnd) {
		dictEnd := len(o.dctx.history)
		if seq.offset > uint64(oLitEnd)+uint64(dictEnd) {
			return errCorruption
		}
		match = dictEnd + match
		if seq.matchLength <= dictEnd-match {
			copy(o.buf[oLitEnd:oLitEnd+seq.matchLength], o.dctx.history[match:])
			return sequenceLength
		}
		length1 := dictEnd - match
		copy(o.buf[oLitEnd:oLitEnd+length1], o.dctx.history[match:])
		op = oLitEnd + length1
		seq.matchLength -= length1
		match = 0
	}
	if seq.offset >= wildCopyVecLen {
		wildCopy(o.buf[op:], o.buf[match:], seq.matchLength, noOverlap, op-match)
		return sequenceLength
	}
	op, match = overlapCopy8(o.buf, op, match, int(seq.offset))
	if seq.matchLength > 8 {
		wildCopy(o.buf[op:], o.buf[match:], seq.matchLength-8, overlapSrcBeforeDst, op-match)
	}
	return sequenceLength
}
