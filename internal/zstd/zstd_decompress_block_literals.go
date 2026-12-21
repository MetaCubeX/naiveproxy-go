// Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/decompress/zstd_decompress_block.c in NaiveProxy v154.0.8037.49-5.

package zstd

const (
	minSequencesSize       = 1
	minCBlockSize          = 2
	minLiteralsFor4Streams = 6
	longNbSeq              = 0x7f00
	blockHeaderSize        = 3
	blockSizeMax           = 1 << 17
	litBufferExtraSize     = 1 << 16
)

type blockType uint32

const (
	btRaw blockType = iota
	btRLE
	btCompressed
	btReserved
)

type blockProperties struct {
	blockType blockType
	lastBlock uint32
	origSize  uint32
}

// Only frame decompression is used by the client. There are no stand-alone
// blocks with an implicit ZSTD_BLOCKSIZE_MAX.
func (dctx *DStream) blockSizeMax() int {
	return int(dctx.fParams.blockSizeMax)
}

func getCBlockSize(src []byte, bp *blockProperties) int {
	if len(src) < blockHeaderSize {
		return errSrcSizeWrong
	}
	cBlockHeader := readLE24(src)
	cSize := cBlockHeader >> 3
	bp.lastBlock = cBlockHeader & 1
	bp.blockType = blockType((cBlockHeader >> 1) & 3)
	bp.origSize = cSize
	if bp.blockType == btRLE {
		return 1
	}
	if bp.blockType == btReserved {
		return errCorruption
	}
	return int(cSize)
}

func (dctx *DStream) allocateLiteralsBuffer(dst []byte, litSize int, streaming bool, expectedWriteSize int, splitImmediately bool) {
	blockSizeMax := dctx.blockSizeMax()

	dctx.litBufferStart = 0
	if !streaming && len(dst) > blockSizeMax+wildCopyOverlength+litSize+wildCopyOverlength {
		dctx.litBufferStart = blockSizeMax + wildCopyOverlength
		litBufferEnd := dctx.litBufferStart + litSize
		dctx.litBuffer = dst[dctx.litBufferStart : litBufferEnd : litBufferEnd+wildCopyOverlength]
		dctx.litBufferLocation = inDst
	} else if litSize <= litBufferExtraSize {
		dctx.litBuffer = dctx.litExtraBuffer[: litSize : litSize+wildCopyOverlength]
		dctx.litBufferLocation = notInDst
	} else {
		if splitImmediately {
			dctx.litBufferStart = expectedWriteSize - litSize + litBufferExtraSize - wildCopyOverlength
			litBufferEnd := dctx.litBufferStart + litSize - litBufferExtraSize
			dctx.litBuffer = dst[dctx.litBufferStart:litBufferEnd:expectedWriteSize]
		} else {
			dctx.litBufferStart = expectedWriteSize - litSize
			// Huffman decoding needs the full span until the tail is moved.
			dctx.litBuffer = dst[dctx.litBufferStart:expectedWriteSize:expectedWriteSize]
		}
		dctx.litBufferLocation = split
	}
}

func (dctx *DStream) decodeLiteralsBlock(src, dst []byte, streaming bool) int {
	srcSize, dstCapacity := len(src), len(dst)
	if srcSize < minCBlockSize {
		return errCorruption
	}
	istart := src
	litEncType := symbolEncodingType(istart[0] & 3)
	blockSizeMax := dctx.blockSizeMax()

	switch litEncType {
	case setRepeat:
		if !dctx.litEntropy {
			return errDictionaryCorrupted
		}
		fallthrough
	case setCompressed:
		if srcSize < 5 {
			return errCorruption
		}
		var lhSize, litSize, litCSize int
		singleStream := false
		lhlCode := uint32(istart[0]>>2) & 3
		lhc := le.Uint32(istart)
		var hufSuccess int
		expectedWriteSize := minInt(blockSizeMax, dstCapacity)

		switch lhlCode {
		case 0, 1:
			singleStream = lhlCode == 0
			lhSize = 3
			litSize = int((lhc >> 4) & 0x3ff)
			litCSize = int((lhc >> 14) & 0x3ff)
		case 2:
			lhSize = 4
			litSize = int((lhc >> 4) & 0x3fff)
			litCSize = int(lhc >> 18)
		case 3:
			lhSize = 5
			litSize = int((lhc >> 4) & 0x3ffff)
			litCSize = int(lhc>>22) + (int(istart[4]) << 10)
		}
		if litSize > 0 && dst == nil {
			return errDstSizeTooSmall
		}
		if litSize > blockSizeMax {
			return errCorruption
		}
		if !singleStream {
			if litSize < minLiteralsFor4Streams {
				return errLiteralsHeaderWrong
			}
		}
		if litCSize+lhSize > srcSize {
			return errCorruption
		}
		if expectedWriteSize < litSize {
			return errDstSizeTooSmall
		}
		dctx.allocateLiteralsBuffer(dst, litSize, streaming, expectedWriteSize, false)
		// No cold dictionary, BMI2 dispatch, or HUF_FORCE_DECOMPRESS_X2.
		input := istart[lhSize : lhSize+litCSize : lhSize+litCSize]
		if litEncType == setRepeat {
			if singleStream {
				hufSuccess = dctx.hufPtr.decompress1XUsingDTable(dctx.litBuffer, input)
			} else {
				hufSuccess = dctx.hufPtr.decompress4XUsingDTable(dctx.litBuffer, input)
			}
		} else {
			if singleStream {
				hufSuccess = dctx.entropy.hufTable.decompress1X1DCtx(dctx.litBuffer, input, &dctx.workspace.huf)
			} else {
				hufSuccess = dctx.entropy.hufTable.decompress4XHufOnly(dctx.litBuffer, input, &dctx.workspace.huf)
			}
		}
		if dctx.litBufferLocation == split {
			// Move the tail first. The remaining literals must leave room for
			// wildCopy without crossing the original end of the block.
			litBufferEnd := len(dctx.litBuffer)
			copy(dctx.litExtraBuffer[:litBufferExtraSize], dctx.litBuffer[litBufferEnd-litBufferExtraSize:])
			copy(dctx.litBuffer[litBufferExtraSize-wildCopyOverlength:], dctx.litBuffer[:litSize-litBufferExtraSize])
			dctx.litBufferStart += litBufferExtraSize - wildCopyOverlength
			dctx.litBuffer = dctx.litBuffer[litBufferExtraSize-wildCopyOverlength : litBufferEnd-wildCopyOverlength]
		}
		if hufSuccess < 0 {
			return errCorruption
		}
		dctx.litPtr = dctx.litBuffer
		dctx.litSize = litSize
		dctx.litEntropy = true
		if litEncType == setCompressed {
			dctx.hufPtr = &dctx.entropy.hufTable
		}
		return litCSize + lhSize

	case setBasic:
		var litSize, lhSize int
		lhlCode := uint32(istart[0]>>2) & 3
		expectedWriteSize := minInt(blockSizeMax, dstCapacity)
		switch lhlCode {
		case 0, 2:
			lhSize = 1
			litSize = int(istart[0] >> 3)
		case 1:
			lhSize = 2
			litSize = int(le.Uint16(istart) >> 4)
		case 3:
			lhSize = 3
			if srcSize < 3 {
				return errCorruption
			}
			litSize = int(readLE24(istart) >> 4)
		}
		if litSize > 0 && dst == nil {
			return errDstSizeTooSmall
		}
		if litSize > blockSizeMax {
			return errCorruption
		}
		if expectedWriteSize < litSize {
			return errDstSizeTooSmall
		}
		dctx.allocateLiteralsBuffer(dst, litSize, streaming, expectedWriteSize, true)
		if lhSize+litSize+wildCopyOverlength > srcSize {
			if lhSize+litSize > srcSize {
				return errCorruption
			}
			if dctx.litBufferLocation == split {
				copy(dctx.litBuffer, istart[lhSize:lhSize+litSize-litBufferExtraSize])
				copy(dctx.litExtraBuffer[:litBufferExtraSize], istart[lhSize+litSize-litBufferExtraSize:lhSize+litSize])
			} else {
				copy(dctx.litBuffer, istart[lhSize:lhSize+litSize])
			}
			dctx.litPtr = dctx.litBuffer
			dctx.litSize = litSize
			return lhSize + litSize
		}
		// Direct references have the same overread allowance as copied literals.
		litBufferEnd := lhSize + litSize
		dctx.litPtr = istart[lhSize : litBufferEnd : litBufferEnd+wildCopyOverlength]
		dctx.litSize = litSize
		dctx.litBufferLocation = notInDst
		return lhSize + litSize

	case setRLE:
		lhlCode := uint32(istart[0]>>2) & 3
		var litSize, lhSize int
		expectedWriteSize := minInt(blockSizeMax, dstCapacity)
		switch lhlCode {
		case 0, 2:
			lhSize = 1
			litSize = int(istart[0] >> 3)
		case 1:
			lhSize = 2
			if srcSize < 3 {
				return errCorruption
			}
			litSize = int(le.Uint16(istart) >> 4)
		case 3:
			lhSize = 3
			if srcSize < 4 {
				return errCorruption
			}
			litSize = int(readLE24(istart) >> 4)
		}
		if litSize > 0 && dst == nil {
			return errDstSizeTooSmall
		}
		if litSize > blockSizeMax {
			return errCorruption
		}
		if expectedWriteSize < litSize {
			return errDstSizeTooSmall
		}
		dctx.allocateLiteralsBuffer(dst, litSize, streaming, expectedWriteSize, true)
		if dctx.litBufferLocation == split {
			memset(dctx.litBuffer[:litSize-litBufferExtraSize], istart[lhSize])
			memset(dctx.litExtraBuffer[:litBufferExtraSize], istart[lhSize])
		} else {
			memset(dctx.litBuffer[:litSize], istart[lhSize])
		}
		dctx.litPtr = dctx.litBuffer
		dctx.litSize = litSize
		return lhSize + 1

	default:
		return errCorruption
	}
}
