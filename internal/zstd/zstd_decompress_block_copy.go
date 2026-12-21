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

// The current prefix starts at dst[0]. The previous wrap occupies the
// virtual interval [-len(history), 0). Check offsets as uint64 before
// indexing either slice. litPtr indexes litLimit, whose length is the
// exclusive end and whose capacity permits WILDCOPY_OVERLENGTH overread.
func execSequenceEnd(dst []byte, op int, seq sequence, litPtr *int, litLimit, history []byte) int {
	oLitEnd := op + seq.litLength
	sequenceLength := seq.litLength + seq.matchLength
	iLitEnd := *litPtr + seq.litLength
	match := oLitEnd - int(seq.offset)
	oendW := len(dst) - wildCopyOverlength

	if sequenceLength > len(dst)-op {
		return errDstSizeTooSmall
	}
	if seq.litLength > len(litLimit)-*litPtr {
		return errCorruption
	}
	safeCopy(dst, op, oendW, litLimit[:len(litLimit)+wildCopyOverlength], *litPtr, seq.litLength, noOverlap)
	op = oLitEnd
	*litPtr = iLitEnd

	if seq.offset > uint64(oLitEnd) {
		dictEnd := len(history)
		if seq.offset > uint64(oLitEnd)+uint64(dictEnd) {
			return errCorruption
		}
		match = dictEnd + match
		if seq.matchLength <= dictEnd-match {
			copy(dst[oLitEnd:oLitEnd+seq.matchLength], history[match:])
			return sequenceLength
		}
		length1 := dictEnd - match
		copy(dst[oLitEnd:oLitEnd+length1], history[match:])
		op = oLitEnd + length1
		seq.matchLength -= length1
		match = 0
	}
	safeCopy(dst, op, oendW, dst, match, seq.matchLength, overlapSrcBeforeDst)
	return sequenceLength
}

func execSequenceEndSplitLitBuffer(dst []byte, op, oendW int, seq sequence, litPtr *int, litLimit, history []byte) int {
	oLitEnd := op + seq.litLength
	sequenceLength := seq.litLength + seq.matchLength
	iLitEnd := *litPtr + seq.litLength
	match := oLitEnd - int(seq.offset)

	if sequenceLength > len(dst)-op {
		return errDstSizeTooSmall
	}
	if seq.litLength > len(litLimit)-*litPtr {
		return errCorruption
	}
	if op > *litPtr && op < iLitEnd {
		return errDstSizeTooSmall
	}
	safeCopyDstBeforeSrc(dst, op, *litPtr, seq.litLength)
	op = oLitEnd
	*litPtr = iLitEnd

	if seq.offset > uint64(oLitEnd) {
		dictEnd := len(history)
		if seq.offset > uint64(oLitEnd)+uint64(dictEnd) {
			return errCorruption
		}
		match = dictEnd + match
		if seq.matchLength <= dictEnd-match {
			copy(dst[oLitEnd:oLitEnd+seq.matchLength], history[match:])
			return sequenceLength
		}
		length1 := dictEnd - match
		copy(dst[oLitEnd:oLitEnd+length1], history[match:])
		op = oLitEnd + length1
		seq.matchLength -= length1
		match = 0
	}
	safeCopy(dst, op, oendW, dst, match, seq.matchLength, overlapSrcBeforeDst)
	return sequenceLength
}

func execSequence(dst []byte, op int, seq sequence, litPtr *int, litLimit, history []byte) int {
	oLitEnd := op + seq.litLength
	sequenceLength := seq.litLength + seq.matchLength
	oMatchEnd := op + sequenceLength
	oendW := len(dst) - wildCopyOverlength
	iLitEnd := *litPtr + seq.litLength
	match := oLitEnd - int(seq.offset)

	if seq.litLength > len(litLimit)-*litPtr || oMatchEnd > oendW || oMatchEnd < op {
		return execSequenceEnd(dst, op, seq, litPtr, litLimit, history)
	}
	copy(dst[op:op+16], litLimit[*litPtr:*litPtr+16])
	if seq.litLength > 16 {
		wildCopy(dst[op+16:], litLimit[*litPtr+16:len(litLimit)+wildCopyOverlength], seq.litLength-16, noOverlap, 0)
	}
	op = oLitEnd
	*litPtr = iLitEnd

	if seq.offset > uint64(oLitEnd) {
		dictEnd := len(history)
		if seq.offset > uint64(oLitEnd)+uint64(dictEnd) {
			return errCorruption
		}
		match = dictEnd + match
		if seq.matchLength <= dictEnd-match {
			copy(dst[oLitEnd:oLitEnd+seq.matchLength], history[match:])
			return sequenceLength
		}
		length1 := dictEnd - match
		copy(dst[oLitEnd:oLitEnd+length1], history[match:])
		op = oLitEnd + length1
		seq.matchLength -= length1
		match = 0
	}
	if seq.offset >= wildCopyVecLen {
		wildCopy(dst[op:], dst[match:], seq.matchLength, noOverlap, op-match)
		return sequenceLength
	}
	op, match = overlapCopy8(dst, op, match, int(seq.offset))
	if seq.matchLength > 8 {
		wildCopy(dst[op:], dst[match:], seq.matchLength-8, overlapSrcBeforeDst, op-match)
	}
	return sequenceLength
}

func execSequenceSplitLitBuffer(dst []byte, op, oendW int, seq sequence, litPtr *int, litLimit, history []byte) int {
	oLitEnd := op + seq.litLength
	sequenceLength := seq.litLength + seq.matchLength
	oMatchEnd := op + sequenceLength
	iLitEnd := *litPtr + seq.litLength
	match := oLitEnd - int(seq.offset)

	if seq.litLength > len(litLimit)-*litPtr || oMatchEnd > oendW || oMatchEnd < op {
		return execSequenceEndSplitLitBuffer(dst, op, oendW, seq, litPtr, litLimit, history)
	}
	copy(dst[op:op+16], litLimit[*litPtr:*litPtr+16])
	if seq.litLength > 16 {
		wildCopy(dst[op+16:], litLimit[*litPtr+16:len(litLimit)+wildCopyOverlength], seq.litLength-16, noOverlap, 0)
	}
	op = oLitEnd
	*litPtr = iLitEnd

	if seq.offset > uint64(oLitEnd) {
		dictEnd := len(history)
		if seq.offset > uint64(oLitEnd)+uint64(dictEnd) {
			return errCorruption
		}
		match = dictEnd + match
		if seq.matchLength <= dictEnd-match {
			copy(dst[oLitEnd:oLitEnd+seq.matchLength], history[match:])
			return sequenceLength
		}
		length1 := dictEnd - match
		copy(dst[oLitEnd:oLitEnd+length1], history[match:])
		op = oLitEnd + length1
		seq.matchLength -= length1
		match = 0
	}
	if seq.offset >= wildCopyVecLen {
		wildCopy(dst[op:], dst[match:], seq.matchLength, noOverlap, op-match)
		return sequenceLength
	}
	op, match = overlapCopy8(dst, op, match, int(seq.offset))
	if seq.matchLength > 8 {
		wildCopy(dst[op:], dst[match:], seq.matchLength-8, overlapSrcBeforeDst, op-match)
	}
	return sequenceLength
}
