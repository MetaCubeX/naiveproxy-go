// Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/decompress/huf_decompress.c in NaiveProxy v154.0.8037.49-5.

package zstd

func (t *hufDTable) decodeSymbolX1(dStream *bitDStream) byte {
	val := dStream.lookBitsFast(uint32(t.tableLog))
	c := t.table[2*val+1]
	dStream.skipBits(uint32(t.table[2*val]))
	return c
}

func (t *hufDTable) decodeStreamX1(dst []byte, bitDPtr *bitDStream) int {
	p, pEnd := 0, len(dst)
	pStart := p
	if pEnd-p > 3 {
		for bitDPtr.reload() == unfinished && p < pEnd-3 {
			dst[p] = t.decodeSymbolX1(bitDPtr)
			p++
			dst[p] = t.decodeSymbolX1(bitDPtr)
			p++
			dst[p] = t.decodeSymbolX1(bitDPtr)
			p++
			dst[p] = t.decodeSymbolX1(bitDPtr)
			p++
		}
	} else {
		bitDPtr.reload()
	}
	for p < pEnd {
		dst[p] = t.decodeSymbolX1(bitDPtr)
		p++
	}
	return pEnd - pStart
}

func (t *hufDTable) decompress1X1UsingDTableInternalBody(dst, cSrc []byte) int {
	var bitD bitDStream
	if ret := bitD.init(cSrc); ret < 0 {
		return ret
	}
	t.decodeStreamX1(dst, &bitD)
	if !bitD.end() {
		return errCorruption
	}
	return len(dst)
}

func (t *hufDTable) decompress4X1UsingDTableInternalBody(dst, cSrc []byte) int {
	dstSize, cSrcSize := len(dst), len(cSrc)
	if cSrcSize < 10 {
		return errCorruption
	}
	if dstSize < 6 {
		return errCorruption
	}
	istart := cSrc
	ostart, oend := 0, dstSize
	olimit := oend - 3
	var bitD1, bitD2, bitD3, bitD4 bitDStream

	length1 := int(le.Uint16(istart))
	length2 := int(le.Uint16(istart[2:]))
	length3 := int(le.Uint16(istart[4:]))
	length4 := cSrcSize - (length1 + length2 + length3 + 6)
	istart1 := 6
	istart2 := istart1 + length1
	istart3 := istart2 + length2
	istart4 := istart3 + length3
	segmentSize := (dstSize + 3) / 4
	opStart2 := ostart + segmentSize
	opStart3 := opStart2 + segmentSize
	opStart4 := opStart3 + segmentSize
	op1, op2, op3, op4 := ostart, opStart2, opStart3, opStart4
	endSignal := true
	if length4 < 0 {
		return errCorruption
	}
	if opStart4 > oend {
		return errCorruption
	}

	if ret := bitD1.init(istart[istart1:istart2]); ret < 0 {
		return ret
	}
	if ret := bitD2.init(istart[istart2:istart3]); ret < 0 {
		return ret
	}
	if ret := bitD3.init(istart[istart3:istart4]); ret < 0 {
		return ret
	}
	if ret := bitD4.init(istart[istart4:]); ret < 0 {
		return ret
	}

	if oend-op4 >= bitContainerBytes {
		for endSignal && op4 < olimit {
			for j := 0; j < 4; j++ {
				dst[op1] = t.decodeSymbolX1(&bitD1)
				op1++
				dst[op2] = t.decodeSymbolX1(&bitD2)
				op2++
				dst[op3] = t.decodeSymbolX1(&bitD3)
				op3++
				dst[op4] = t.decodeSymbolX1(&bitD4)
				op4++
			}
			// Reload all four streams even after the first one ends.
			endSignal = bitD1.reloadFast() == unfinished
			endSignal = bitD2.reloadFast() == unfinished && endSignal
			endSignal = bitD3.reloadFast() == unfinished && endSignal
			endSignal = bitD4.reloadFast() == unfinished && endSignal
		}
	}

	if op1 > opStart2 {
		return errCorruption
	}
	if op2 > opStart3 {
		return errCorruption
	}
	if op3 > opStart4 {
		return errCorruption
	}
	t.decodeStreamX1(dst[op1:opStart2], &bitD1)
	t.decodeStreamX1(dst[op2:opStart3], &bitD2)
	t.decodeStreamX1(dst[op3:opStart4], &bitD3)
	t.decodeStreamX1(dst[op4:oend], &bitD4)

	endCheck := bitD1.end() && bitD2.end() && bitD3.end() && bitD4.end()
	if !endCheck {
		return errCorruption
	}
	return dstSize
}

func (t *hufDTable) decompress4X1UsingDTableInternal(dst, cSrc []byte) int {
	if ret := t.decompress4X1UsingDTableInternalFast(dst, cSrc); ret != 0 {
		return ret
	}
	return t.decompress4X1UsingDTableInternalBody(dst, cSrc)
}

func (t *hufDTable) decompress4X1DCtx(dst, cSrc []byte, wksp *hufReadDTableWorkspace) int {
	ip := cSrc
	hSize := t.readDTableX1(cSrc, wksp)
	if hSize < 0 {
		return hSize
	}
	if hSize >= len(cSrc) {
		return errSrcSizeWrong
	}
	ip = ip[hSize:]
	return t.decompress4X1UsingDTableInternal(dst, ip)
}

func (t *hufDTable) decodeSymbolX2(dst []byte, dStream *bitDStream) int {
	val := dStream.lookBitsFast(uint32(t.tableLog))
	d := t.table[4*val : 4*val+4]
	copy(dst[:2], d[:2])
	dStream.skipBits(uint32(d[2]))
	return int(d[3])
}

func (t *hufDTable) decodeLastSymbolX2(dst []byte, dStream *bitDStream) int {
	val := dStream.lookBitsFast(uint32(t.tableLog))
	d := t.table[4*val : 4*val+4]
	dst[0] = d[0]
	if d[3] == 1 {
		dStream.skipBits(uint32(d[2]))
	} else {
		if dStream.bitsConsumed < bitContainerBits {
			dStream.skipBits(uint32(d[2]))
			if dStream.bitsConsumed > bitContainerBits {
				dStream.bitsConsumed = bitContainerBits
			}
		}
	}
	return 1
}

func (t *hufDTable) decodeStreamX2(dst []byte, bitD *bitDStream) int {
	p, pEnd := 0, len(dst)
	if pEnd-p >= bitContainerBytes {
		if t.tableLog <= hufFastTableLog {
			for bitD.reload() == unfinished && p < pEnd-9 {
				p += t.decodeSymbolX2(dst[p:], bitD)
				p += t.decodeSymbolX2(dst[p:], bitD)
				p += t.decodeSymbolX2(dst[p:], bitD)
				p += t.decodeSymbolX2(dst[p:], bitD)
				p += t.decodeSymbolX2(dst[p:], bitD)
			}
		} else {
			for bitD.reload() == unfinished && p < pEnd-(bitContainerBytes-1) {
				p += t.decodeSymbolX2(dst[p:], bitD)
				p += t.decodeSymbolX2(dst[p:], bitD)
				p += t.decodeSymbolX2(dst[p:], bitD)
				p += t.decodeSymbolX2(dst[p:], bitD)
			}
		}
	} else {
		bitD.reload()
	}
	if pEnd-p >= 2 {
		for bitD.reload() == unfinished && p <= pEnd-2 {
			p += t.decodeSymbolX2(dst[p:], bitD)
		}
		for p <= pEnd-2 {
			p += t.decodeSymbolX2(dst[p:], bitD)
		}
	}
	if p < pEnd {
		p += t.decodeLastSymbolX2(dst[p:], bitD)
	}
	return p
}

func (t *hufDTable) decompress1X2UsingDTableInternalBody(dst, cSrc []byte) int {
	var bitD bitDStream
	if ret := bitD.init(cSrc); ret < 0 {
		return ret
	}
	t.decodeStreamX2(dst, &bitD)
	if !bitD.end() {
		return errCorruption
	}
	return len(dst)
}

func (t *hufDTable) decompress4X2UsingDTableInternalBody(dst, cSrc []byte) int {
	dstSize, cSrcSize := len(dst), len(cSrc)
	if cSrcSize < 10 {
		return errCorruption
	}
	if dstSize < 6 {
		return errCorruption
	}
	istart := cSrc
	ostart, oend := 0, dstSize
	olimit := oend - (bitContainerBytes - 1)
	var bitD1, bitD2, bitD3, bitD4 bitDStream

	length1 := int(le.Uint16(istart))
	length2 := int(le.Uint16(istart[2:]))
	length3 := int(le.Uint16(istart[4:]))
	length4 := cSrcSize - (length1 + length2 + length3 + 6)
	istart1 := 6
	istart2 := istart1 + length1
	istart3 := istart2 + length2
	istart4 := istart3 + length3
	segmentSize := (dstSize + 3) / 4
	opStart2 := ostart + segmentSize
	opStart3 := opStart2 + segmentSize
	opStart4 := opStart3 + segmentSize
	op1, op2, op3, op4 := ostart, opStart2, opStart3, opStart4
	endSignal := true
	if length4 < 0 {
		return errCorruption
	}
	if opStart4 > oend {
		return errCorruption
	}

	if ret := bitD1.init(istart[istart1:istart2]); ret < 0 {
		return ret
	}
	if ret := bitD2.init(istart[istart2:istart3]); ret < 0 {
		return ret
	}
	if ret := bitD3.init(istart[istart3:istart4]); ret < 0 {
		return ret
	}
	if ret := bitD4.init(istart[istart4:]); ret < 0 {
		return ret
	}

	if oend-op4 >= bitContainerBytes {
		for endSignal && op4 < olimit {
			// The other streams may have emitted more bytes than stream four.
			if op1 >= olimit || op2 >= olimit || op3 >= olimit {
				return errCorruption
			}
			for j := 0; j < 4; j++ {
				op1 += t.decodeSymbolX2(dst[op1:], &bitD1)
				op2 += t.decodeSymbolX2(dst[op2:], &bitD2)
				op3 += t.decodeSymbolX2(dst[op3:], &bitD3)
				op4 += t.decodeSymbolX2(dst[op4:], &bitD4)
			}
			// Reload all four streams even after the first one ends.
			endSignal = bitD1.reloadFast() == unfinished
			endSignal = bitD2.reloadFast() == unfinished && endSignal
			endSignal = bitD3.reloadFast() == unfinished && endSignal
			endSignal = bitD4.reloadFast() == unfinished && endSignal
		}
	}

	if op1 > opStart2 {
		return errCorruption
	}
	if op2 > opStart3 {
		return errCorruption
	}
	if op3 > opStart4 {
		return errCorruption
	}
	t.decodeStreamX2(dst[op1:opStart2], &bitD1)
	t.decodeStreamX2(dst[op2:opStart3], &bitD2)
	t.decodeStreamX2(dst[op3:opStart4], &bitD3)
	t.decodeStreamX2(dst[op4:oend], &bitD4)

	endCheck := bitD1.end() && bitD2.end() && bitD3.end() && bitD4.end()
	if !endCheck {
		return errCorruption
	}
	return dstSize
}

func (t *hufDTable) decompress4X2UsingDTableInternal(dst, cSrc []byte) int {
	if ret := t.decompress4X2UsingDTableInternalFast(dst, cSrc); ret != 0 {
		return ret
	}
	return t.decompress4X2UsingDTableInternalBody(dst, cSrc)
}

func (t *hufDTable) decompress4X2DCtx(dst, cSrc []byte, wksp *hufReadDTableWorkspace) int {
	ip := cSrc
	hSize := t.readDTableX2(cSrc, wksp)
	if hSize < 0 {
		return hSize
	}
	if hSize >= len(cSrc) {
		return errSrcSizeWrong
	}
	ip = ip[hSize:]
	return t.decompress4X2UsingDTableInternal(dst, ip)
}

type algoTimeEntry struct {
	tableTime, decode256Time uint32
}

func selectDecoder(dstSize, cSrcSize int) bool {
	q := 15
	if cSrcSize < dstSize {
		q = cSrcSize * 16 / dstSize
	}
	d256 := uint32(dstSize >> 8)
	dTime0 := algoTime[q][0].tableTime + algoTime[q][0].decode256Time*d256
	dTime1 := algoTime[q][1].tableTime + algoTime[q][1].decode256Time*d256
	dTime1 += dTime1 >> 5
	return dTime1 < dTime0
}

func (t *hufDTable) decompress1XUsingDTable(dst, cSrc []byte) int {
	dtd := t.dTableDesc
	if dtd.tableType != 0 {
		return t.decompress1X2UsingDTableInternalBody(dst, cSrc)
	}
	return t.decompress1X1UsingDTableInternalBody(dst, cSrc)
}

func (t *hufDTable) decompress1X1DCtx(dst, cSrc []byte, wksp *hufReadDTableWorkspace) int {
	ip := cSrc
	hSize := t.readDTableX1(cSrc, wksp)
	if hSize < 0 {
		return hSize
	}
	if hSize >= len(cSrc) {
		return errSrcSizeWrong
	}
	ip = ip[hSize:]
	return t.decompress1X1UsingDTableInternalBody(dst, ip)
}

func (t *hufDTable) decompress4XUsingDTable(dst, cSrc []byte) int {
	dtd := t.dTableDesc
	if dtd.tableType != 0 {
		return t.decompress4X2UsingDTableInternal(dst, cSrc)
	}
	return t.decompress4X1UsingDTableInternal(dst, cSrc)
}

func (t *hufDTable) decompress4XHufOnly(dst, cSrc []byte, wksp *hufReadDTableWorkspace) int {
	if len(dst) == 0 {
		return errDstSizeTooSmall
	}
	if len(cSrc) == 0 {
		return errCorruption
	}
	algoNb := selectDecoder(len(dst), len(cSrc))
	if algoNb {
		return t.decompress4X2DCtx(dst, cSrc, wksp)
	}
	return t.decompress4X1DCtx(dst, cSrc, wksp)
}
