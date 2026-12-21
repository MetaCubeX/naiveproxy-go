// Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/decompress/zstd_decompress.c in NaiveProxy v154.0.8037.49-5.

package zstd

import "unsafe"

const (
	magicNumber         = 0xfd2fb528
	magicSkippableStart = 0x184d2a50
	magicSkippableMask  = 0xfffffff0
	minInputSize        = 5
	frameHeaderSizeMin  = 6
	frameHeaderSizeMax  = 18
	skippableHeaderSize = 8
	contentSizeUnknown  = ^uint64(0)
	contentSizeError    = ^uint64(0) - 1
)

type frameType uint32

const (
	standardFrame frameType = iota
	skippableFrame
)

type frameHeader struct {
	frameContentSize uint64
	windowSize       uint64
	blockSizeMax     uint32
	frameType        frameType
	headerSize       uint32
	dictID           uint32
	checksumFlag     uint32
}

// ZSTD_DCtx_resetParameters. The client only uses ZSTD_f_zstd1, buffered
// output, checksum validation, and no external dictionary.
func (dctx *DStream) resetParameters() {
	dctx.maxWindowSize = (1 << windowLogLimitDefault) + 1
}

func (dctx *DStream) initDCtxInternal() {
	dctx.inBuff = nil
	dctx.outBuff = nil
	dctx.streamStage = streamInit
	dctx.noForwardProgress = 0
	dctx.oversizedDuration = 0
	dctx.resetParameters()
}

// Go owns the allocation instead of the custom memory callbacks.
func createDCtxInternal() *DStream {
	dctx := new(DStream)
	dctx.initDCtxInternal()
	return dctx
}

func CreateDCtxAdvanced() *DStream {
	return createDCtxInternal()
}

func frameHeaderSizeInternal(src []byte) int {
	if len(src) < minInputSize {
		return errSrcSizeWrong
	}
	fhd := src[minInputSize-1]
	dictID := fhd & 3
	singleSegment := (fhd >> 5) & 1
	fcsID := fhd >> 6
	headerSize := minInputSize + int(1-singleSegment) + didFieldSize[dictID] + fcsFieldSize[fcsID]
	if singleSegment != 0 && fcsID == 0 {
		headerSize++
	}
	return headerSize
}

func getFrameHeaderAdvanced(h *frameHeader, src []byte) int {
	if len(src) < minInputSize {
		if len(src) > 0 {
			toCopy := minInt(4, len(src))
			var hbuf [4]byte
			le.PutUint32(hbuf[:], magicNumber)
			copy(hbuf[:], src[:toCopy])
			if le.Uint32(hbuf[:]) != magicNumber {
				le.PutUint32(hbuf[:], magicSkippableStart)
				copy(hbuf[:], src[:toCopy])
				if le.Uint32(hbuf[:])&magicSkippableMask != magicSkippableStart {
					return errPrefixUnknown
				}
			}
		}
		return minInputSize
	}
	*h = frameHeader{}
	magic := le.Uint32(src)
	if magic != magicNumber {
		if magic&magicSkippableMask == magicSkippableStart {
			if len(src) < skippableHeaderSize {
				return skippableHeaderSize
			}
			h.frameType = skippableFrame
			h.dictID = magic - magicSkippableStart
			h.headerSize = skippableHeaderSize
			h.frameContentSize = uint64(le.Uint32(src[frameIDSize:]))
			return 0
		}
		return errPrefixUnknown
	}
	size := frameHeaderSizeInternal(src)
	if len(src) < size {
		return size
	}
	h.headerSize = uint32(size)
	fhdByte := src[minInputSize-1]
	pos := minInputSize
	dictIDSizeCode := fhdByte & 3
	checksumFlag := uint32(fhdByte>>2) & 1
	singleSegment := fhdByte&32 != 0
	fcsID := fhdByte >> 6
	var windowSize uint64
	var dictID uint32
	frameContentSize := contentSizeUnknown
	if fhdByte&8 != 0 {
		return errFrameParameterUnsupported
	}
	if !singleSegment {
		wlByte := src[pos]
		pos++
		windowLog := (wlByte >> 3) + windowLogAbsoluteMin
		if windowLog > windowLogMax {
			return ErrWindowTooLarge
		}
		windowSize = 1 << windowLog
		windowSize += (windowSize >> 3) * uint64(wlByte&7)
	}
	switch dictIDSizeCode {
	case 1:
		dictID = uint32(src[pos])
		pos++
	case 2:
		dictID = uint32(le.Uint16(src[pos:]))
		pos += 2
	case 3:
		dictID = le.Uint32(src[pos:])
		pos += 4
	}
	switch fcsID {
	case 0:
		if singleSegment {
			frameContentSize = uint64(src[pos])
		}
	case 1:
		frameContentSize = uint64(le.Uint16(src[pos:])) + 256
	case 2:
		frameContentSize = uint64(le.Uint32(src[pos:]))
	case 3:
		frameContentSize = le.Uint64(src[pos:])
	}
	if singleSegment {
		windowSize = frameContentSize
	}
	h.frameType = standardFrame
	h.frameContentSize = frameContentSize
	h.windowSize = windowSize
	h.blockSizeMax = uint32(minUint64(windowSize, blockSizeMax))
	h.dictID = dictID
	h.checksumFlag = checksumFlag
	return 0
}

func readSkippableFrameSize(src []byte) int {
	if len(src) < skippableHeaderSize {
		return errSrcSizeWrong
	}
	sizeU32 := le.Uint32(src[frameIDSize:])
	if sizeU32+skippableHeaderSize < sizeU32 {
		return errFrameParameterUnsupported
	}
	skippableSize := uint64(skippableHeaderSize) + uint64(sizeU32)
	if skippableSize > uint64(len(src)) {
		return errSrcSizeWrong
	}
	return int(skippableSize)
}

func (dctx *DStream) decodeFrameHeader(src []byte) int {
	r := getFrameHeaderAdvanced(&dctx.fParams, src)
	if r < 0 {
		return r
	}
	if r > 0 {
		return errSrcSizeWrong
	}
	if dctx.fParams.dictID != 0 {
		return errDictionaryWrong
	}
	dctx.validateChecksum = dctx.fParams.checksumFlag != 0
	if dctx.validateChecksum {
		dctx.xxhState.reset(0)
	}
	dctx.processedCSize += uint64(len(src))
	return 0
}

type frameSizeInfo struct {
	nbBlocks          int
	compressedSize    int
	decompressedBound uint64
}

func errorFrameSizeInfo(ret int) frameSizeInfo {
	return frameSizeInfo{compressedSize: ret, decompressedBound: contentSizeError}
}

func findFrameSizeInfo(src []byte) frameSizeInfo {
	var info frameSizeInfo
	if len(src) >= skippableHeaderSize && le.Uint32(src)&magicSkippableMask == magicSkippableStart {
		info.compressedSize = readSkippableFrameSize(src)
		return info
	}
	ip := 0
	remainingSize := len(src)
	nbBlocks := 0
	var zfh frameHeader
	ret := getFrameHeaderAdvanced(&zfh, src)
	if ret < 0 {
		return errorFrameSizeInfo(ret)
	}
	if ret > 0 {
		return errorFrameSizeInfo(errSrcSizeWrong)
	}
	ip += int(zfh.headerSize)
	remainingSize -= int(zfh.headerSize)
	for {
		var bp blockProperties
		cBlockSize := getCBlockSize(src[ip:], &bp)
		if cBlockSize < 0 {
			return errorFrameSizeInfo(cBlockSize)
		}
		if blockHeaderSize+cBlockSize > remainingSize {
			return errorFrameSizeInfo(errSrcSizeWrong)
		}
		ip += blockHeaderSize + cBlockSize
		remainingSize -= blockHeaderSize + cBlockSize
		nbBlocks++
		if bp.lastBlock != 0 {
			break
		}
	}
	if zfh.checksumFlag != 0 {
		if remainingSize < 4 {
			return errorFrameSizeInfo(errSrcSizeWrong)
		}
		ip += 4
	}
	info.nbBlocks = nbBlocks
	info.compressedSize = ip
	if zfh.frameContentSize != contentSizeUnknown {
		info.decompressedBound = zfh.frameContentSize
	} else {
		info.decompressedBound = uint64(nbBlocks) * uint64(zfh.blockSizeMax)
	}
	return info
}

func findFrameCompressedSizeAdvanced(src []byte) int {
	info := findFrameSizeInfo(src)
	return info.compressedSize
}

func copyRawBlock(dst, src []byte) int {
	if len(src) > len(dst) {
		return errDstSizeTooSmall
	}
	return copy(dst, src)
}

func setRLEBlock(dst []byte, b byte, size int) int {
	if size > len(dst) {
		return errDstSizeTooSmall
	}
	memset(dst[:size], b)
	return size
}

// ip and len(ip) carry the source pointer and remainingSrcSize together.
// Commit both to the caller only after checking the frame size and checksum.
func (dctx *DStream) decompressFrame(dst []byte, srcPtr *[]byte) int {
	ip := *srcPtr
	oend := len(dst)
	op := 0
	if len(ip) < frameHeaderSizeMin+blockHeaderSize {
		return errSrcSizeWrong
	}
	frameHeaderSize := frameHeaderSizeInternal(ip[:minInputSize])
	if frameHeaderSize < 0 {
		return frameHeaderSize
	}
	if len(ip) < frameHeaderSize+blockHeaderSize {
		return errSrcSizeWrong
	}
	if r := dctx.decodeFrameHeader(ip[:frameHeaderSize]); r < 0 {
		return r
	}
	ip = ip[frameHeaderSize:]

	// The client leaves maxBlockSizeParam at zero.
	for {
		oBlockEnd := oend
		var decodedSize int
		var bp blockProperties
		cBlockSize := getCBlockSize(ip, &bp)
		if cBlockSize < 0 {
			return cBlockSize
		}
		ip = ip[blockHeaderSize:]
		if cBlockSize > len(ip) {
			return errSrcSizeWrong
		}
		// In-place decompression must leave the current input block intact,
		// including when literals are stored past the end of the output.
		if len(ip) != 0 && op < oBlockEnd {
			if distance := uintptr(unsafe.Pointer(&ip[0])) - uintptr(unsafe.Pointer(&dst[op])); distance < uintptr(oBlockEnd-op) {
				oBlockEnd = op + int(distance)
			}
		}
		switch bp.blockType {
		case btCompressed:
			decodedSize = dctx.decompressBlockInternal(dst[:oBlockEnd:oBlockEnd], op, ip[:cBlockSize:cBlockSize], false)
		case btRaw:
			// Like memmove, copy permits overlapping source and destination.
			decodedSize = copyRawBlock(dst[op:oend], ip[:cBlockSize:cBlockSize])
		case btRLE:
			decodedSize = setRLEBlock(dst[op:oBlockEnd], ip[0], int(bp.origSize))
		default:
			return errCorruption
		}
		if decodedSize < 0 {
			return decodedSize
		}
		if dctx.validateChecksum {
			dctx.xxhState.update(dst[op : op+decodedSize])
		}
		if decodedSize != 0 {
			op += decodedSize
		}
		ip = ip[cBlockSize:]
		if bp.lastBlock != 0 {
			break
		}
	}

	if dctx.fParams.frameContentSize != contentSizeUnknown {
		if uint64(op) != dctx.fParams.frameContentSize {
			return errCorruption
		}
	}
	if dctx.fParams.checksumFlag != 0 {
		if len(ip) < 4 {
			return errChecksumWrong
		}
		checkCalc := uint32(dctx.xxhState.digest())
		checkRead := le.Uint32(ip)
		if checkRead != checkCalc {
			return errChecksumWrong
		}
		ip = ip[4:]
	}
	*srcPtr = ip
	return op
}

// ZSTD_decompress_usingDDict passes a null dictionary to
// ZSTD_decompressMultiFrame on the buffered stream's single-pass shortcut.
func (dctx *DStream) decompressMultiFrame(dst, src []byte) int {
	op := 0
	moreThan1Frame := false
	for len(src) >= minInputSize {
		magic := le.Uint32(src)
		if magic&magicSkippableMask == magicSkippableStart {
			skippableSize := readSkippableFrameSize(src)
			if skippableSize < 0 {
				return skippableSize
			}
			src = src[skippableSize:]
			continue
		}
		dctx.decompressBegin()
		dctx.checkContinuity(dst[op:], 0)
		res := dctx.decompressFrame(dst[op:], &src)
		// After a successful frame, a bad prefix means trailing input.
		if res == errPrefixUnknown && moreThan1Frame {
			return errSrcSizeWrong
		}
		if res < 0 {
			return res
		}
		if res != 0 {
			op += res
		}
		moreThan1Frame = true
	}
	if len(src) != 0 {
		return errSrcSizeWrong
	}
	return op
}

func (dctx *DStream) nextSrcSizeToDecompress() uint64 {
	return dctx.expected
}

func (dctx *DStream) nextSrcSizeToDecompressWithInputSize(inputSize uint64) uint64 {
	if dctx.stage != decompressBlock && dctx.stage != decompressLastBlock {
		return dctx.expected
	}
	if dctx.bType != btRaw {
		return dctx.expected
	}
	return bounded(1, inputSize, dctx.expected)
}

type nextInputType uint32

const (
	nitFrameHeader nextInputType = iota
	nitBlockHeader
	nitBlock
	nitLastBlock
	nitChecksum
	nitSkippableFrame
)

func (dctx *DStream) nextInputType() nextInputType {
	switch dctx.stage {
	default:
		fallthrough
	case getFrameHeaderSize, decodeFrameHeader:
		return nitFrameHeader
	case decodeBlockHeader:
		return nitBlockHeader
	case decompressBlock:
		return nitBlock
	case decompressLastBlock:
		return nitLastBlock
	case checkChecksum:
		return nitChecksum
	case decodeSkippableHeader, skipFrame:
		return nitSkippableFrame
	}
}

func (dctx *DStream) isSkipFrame() bool {
	return dctx.stage == skipFrame
}

// The stream front end consumes all frame and skip headers before entering
// this function. For skippable frames no backing slice is needed.
func (dctx *DStream) decompressContinue(dst []byte, start int, src []byte, srcSize uint64) int {
	if srcSize != dctx.nextSrcSizeToDecompressWithInputSize(srcSize) {
		return errSrcSizeWrong
	}
	dctx.checkContinuity(dst, start)
	dctx.processedCSize += srcSize
	switch dctx.stage {
	case decodeBlockHeader:
		var bp blockProperties
		cBlockSize := getCBlockSize(src, &bp)
		if cBlockSize < 0 {
			return cBlockSize
		}
		if cBlockSize > int(dctx.fParams.blockSizeMax) {
			return errCorruption
		}
		dctx.expected = uint64(cBlockSize)
		dctx.bType = bp.blockType
		dctx.rleSize = int(bp.origSize)
		if cBlockSize != 0 {
			if bp.lastBlock != 0 {
				dctx.stage = decompressLastBlock
			} else {
				dctx.stage = decompressBlock
			}
			return 0
		}
		if bp.lastBlock != 0 {
			if dctx.fParams.checksumFlag != 0 {
				dctx.expected = 4
				dctx.stage = checkChecksum
			} else {
				dctx.expected = 0
				dctx.stage = getFrameHeaderSize
			}
		} else {
			dctx.expected = blockHeaderSize
			dctx.stage = decodeBlockHeader
		}
		return 0
	case decompressLastBlock, decompressBlock:
		var rSize int
		switch dctx.bType {
		case btCompressed:
			rSize = dctx.decompressBlockInternal(dst, start, src, true)
			dctx.expected = 0
		case btRaw:
			rSize = copyRawBlock(dst[start:], src)
			if rSize < 0 {
				return rSize
			}
			dctx.expected -= uint64(rSize)
		case btRLE:
			rSize = setRLEBlock(dst[start:], src[0], dctx.rleSize)
			dctx.expected = 0
		default:
			return errCorruption
		}
		if rSize < 0 {
			return rSize
		}
		if rSize > int(dctx.fParams.blockSizeMax) {
			return errCorruption
		}
		dctx.decodedSize += uint64(rSize)
		if dctx.validateChecksum {
			dctx.xxhState.update(dst[start : start+rSize])
		}
		dctx.previousDstEnd = start + rSize
		if dctx.expected > 0 {
			return rSize
		}
		if dctx.stage == decompressLastBlock {
			if dctx.fParams.frameContentSize != contentSizeUnknown && dctx.decodedSize != dctx.fParams.frameContentSize {
				return errCorruption
			}
			if dctx.fParams.checksumFlag != 0 {
				dctx.expected = 4
				dctx.stage = checkChecksum
			} else {
				dctx.expected = 0
				dctx.stage = getFrameHeaderSize
			}
		} else {
			dctx.stage = decodeBlockHeader
			dctx.expected = blockHeaderSize
		}

		return rSize
	case checkChecksum:
		if dctx.validateChecksum {
			h32 := uint32(dctx.xxhState.digest())
			check32 := le.Uint32(src)
			if check32 != h32 {
				return errChecksumWrong
			}
		}
		dctx.expected = 0
		dctx.stage = getFrameHeaderSize
		return 0
	case skipFrame:
		dctx.expected = 0
		dctx.stage = getFrameHeaderSize
		return 0
	default:
		return errGeneric
	}
}

func (dctx *DStream) decompressBegin() {
	dctx.expected = minInputSize
	dctx.stage = getFrameHeaderSize
	dctx.processedCSize = 0
	dctx.decodedSize = 0
	dctx.previousDstEnd = 0
	dctx.history = nil
	dctx.entropy.hufTable.dTableDesc = dTableDesc{maxTableLog: hufDTableCapacityLog, reserved: hufDTableCapacityLog}
	dctx.litEntropy = false
	dctx.fseEntropy = false
	dctx.bType = btReserved
	dctx.entropy.rep = repStartValue
	dctx.entropy.llTable.cells = dctx.entropy.llCells[:]
	dctx.entropy.mlTable.cells = dctx.entropy.mlCells[:]
	dctx.entropy.ofTable.cells = dctx.entropy.ofCells[:]
	dctx.llTptr = &dctx.entropy.llTable
	dctx.mlTptr = &dctx.entropy.mlTable
	dctx.ofTptr = &dctx.entropy.ofTable
	dctx.hufPtr = &dctx.entropy.hufTable
}
