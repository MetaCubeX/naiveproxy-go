// Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/decompress/zstd_decompress.c in NaiveProxy v154.0.8037.49-5.

// Package zstd decodes Zstandard streams for HTTP content filtering.
package zstd

import "math/bits"

const (
	windowLogAbsoluteMin         = 10
	windowLogMax                 = 30 + bits.UintSize/64 // ZSTD_WINDOWLOG_MAX_32 (30) or ZSTD_WINDOWLOG_MAX_64 (31)
	windowLogLimitDefault        = 27
	workspaceTooLargeFactor      = 3
	workspaceTooLargeMaxDuration = 128
	noForwardProgressMax         = 16
)

type DParameter uint32

const WindowLogMax DParameter = 100

type bounds struct {
	err                    int
	lowerBound, upperBound int
}

func dParamGetBounds(param DParameter) bounds {
	switch param {
	case WindowLogMax:
		return bounds{lowerBound: windowLogAbsoluteMin, upperBound: windowLogMax}
	default:
		return bounds{err: errParameterUnsupported}
	}
}

func dParamWithinBounds(param DParameter, value int) bool {
	b := dParamGetBounds(param)
	if b.err < 0 {
		return false
	}
	if value < b.lowerBound {
		return false
	}
	if value > b.upperBound {
		return false
	}
	return true
}

// SetParameter implements the ZSTD_DCtx_setParameter options used by Chromium.
func (dctx *DStream) SetParameter(param DParameter, value int) int {
	if dctx.streamStage != streamInit {
		return errStageWrong
	}
	switch param {
	case WindowLogMax:
		if value == 0 {
			value = windowLogLimitDefault
		}
		if !dParamWithinBounds(param, value) {
			return errParameterOutOfBound
		}
		dctx.maxWindowSize = 1 << value
		return 0
	default:
		return errParameterUnsupported
	}
}

func decodingBufferSizeInternal(windowSize, frameContentSize uint64, blockSizeMaxParam int) int {
	blockSize := minUint64(minUint64(windowSize, blockSizeMax), uint64(blockSizeMaxParam))
	neededRBSize := windowSize + blockSize*2 + wildCopyOverlength*2
	neededSize := minUint64(frameContentSize, neededRBSize)
	minRBSize := int(neededSize)
	if minRBSize < 0 || uint64(minRBSize) != neededSize {
		return ErrWindowTooLarge
	}
	return minRBSize
}

func (zds *DStream) isOverflow(neededInBuffSize, neededOutBuffSize int) bool {
	return uint64(len(zds.inBuff)+len(zds.outBuff)) >= uint64(neededInBuffSize+neededOutBuffSize)*workspaceTooLargeFactor
}

func (zds *DStream) updateOversizedDuration(neededInBuffSize, neededOutBuffSize int) {
	if zds.isOverflow(neededInBuffSize, neededOutBuffSize) {
		zds.oversizedDuration++
	} else {
		zds.oversizedDuration = 0
	}
}

func (zds *DStream) isOversizedTooLong() bool {
	return zds.oversizedDuration >= workspaceTooLargeMaxDuration
}

func (zds *DStream) decompressContinueStream(src []byte, size uint64) int {
	isSkipFrame := zds.isSkipFrame()
	dst := zds.outBuff
	if isSkipFrame {
		dst = dst[:zds.outStart]
	}
	decodedSize := zds.decompressContinue(dst, zds.outStart, src, size)
	if decodedSize < 0 {
		return decodedSize
	}
	if decodedSize == 0 && !isSkipFrame {
		zds.streamStage = streamRead
	} else {
		zds.outEnd = zds.outStart + decodedSize
		zds.streamStage = streamFlush
	}
	return 0
}

// DecompressStream uses the standard ZSTD_bm_buffered mode and returns the
// input hint from ZSTD_decompressStream. Zero marks the end of one frame.
// On an error, discard the decoder and any output from the failed call.
func (zds *DStream) DecompressStream(input, output []byte) (used, written, hint int) {
	ip, op := 0, 0
	for someMoreWork := true; someMoreWork; {
		switch zds.streamStage {
		case streamInit:
			zds.streamStage = streamLoadHeader
			zds.lhSize = 0
			zds.inPos = 0
			zds.outStart = 0
			zds.outEnd = 0
			zds.hostageByte = false
			fallthrough
		case streamLoadHeader:
			hSize := getFrameHeaderAdvanced(&zds.fParams, zds.headerBuffer[:zds.lhSize])
			if hSize < 0 {
				return 0, 0, hSize
			}
			if hSize != 0 {
				toLoad := hSize - zds.lhSize
				remainingInput := len(input) - ip
				if toLoad > remainingInput {
					if remainingInput > 0 {
						copy(zds.headerBuffer[zds.lhSize:], input[ip:])
						zds.lhSize += remainingInput
					}
					if h := getFrameHeaderAdvanced(&zds.fParams, zds.headerBuffer[:zds.lhSize]); h < 0 {
						return len(input), 0, h
					}
					if hSize < frameHeaderSizeMin {
						hSize = frameHeaderSizeMin
					}
					return len(input), 0, hSize - zds.lhSize + blockHeaderSize
				}
				copy(zds.headerBuffer[zds.lhSize:hSize], input[ip:ip+toLoad])
				zds.lhSize = hSize
				ip += toLoad
				break
			}
			if zds.fParams.frameContentSize != contentSizeUnknown &&
				zds.fParams.frameType != skippableFrame &&
				uint64(len(output)-op) >= zds.fParams.frameContentSize {
				cSize := findFrameCompressedSizeAdvanced(input)
				if cSize >= 0 && cSize <= len(input) {
					decompressedSize := zds.decompressMultiFrame(output[op:], input[:cSize])
					if decompressedSize < 0 {
						return 0, 0, decompressedSize
					}
					ip = cSize
					op += decompressedSize
					zds.expected = 0
					zds.streamStage = streamInit
					someMoreWork = false
					break
				}
			}
			zds.decompressBegin()
			if le.Uint32(zds.headerBuffer[:])&magicSkippableMask == magicSkippableStart {
				zds.expected = uint64(le.Uint32(zds.headerBuffer[frameIDSize:]))
				zds.stage = skipFrame
			} else {
				if r := zds.decodeFrameHeader(zds.headerBuffer[:zds.lhSize]); r < 0 {
					return 0, 0, r
				}
				zds.expected = blockHeaderSize
				zds.stage = decodeBlockHeader
			}
			if zds.fParams.windowSize < 1<<windowLogAbsoluteMin {
				zds.fParams.windowSize = 1 << windowLogAbsoluteMin
			}
			if zds.fParams.windowSize > zds.maxWindowSize {
				return 0, 0, ErrWindowTooLarge
			}
			neededInBuffSize := int(zds.fParams.blockSizeMax)
			if neededInBuffSize < 4 {
				neededInBuffSize = 4
			}
			neededOutBuffSize := decodingBufferSizeInternal(zds.fParams.windowSize, zds.fParams.frameContentSize, int(zds.fParams.blockSizeMax))
			if neededOutBuffSize < 0 || neededOutBuffSize > int(^uint(0)>>1)-neededInBuffSize {
				return 0, 0, ErrWindowTooLarge
			}
			zds.updateOversizedDuration(neededInBuffSize, neededOutBuffSize)
			tooSmall := len(zds.inBuff) < neededInBuffSize || len(zds.outBuff) < neededOutBuffSize
			tooLarge := zds.isOversizedTooLong()
			if tooSmall || tooLarge {
				bufferSize := neededInBuffSize + neededOutBuffSize
				// Drop both views of the old allocation before requesting its replacement.
				zds.inBuff = nil
				zds.outBuff = nil
				buf := make([]byte, bufferSize)
				zds.inBuff = buf[:neededInBuffSize:neededInBuffSize]
				zds.outBuff = buf[neededInBuffSize:]
			}
			zds.streamStage = streamRead
			fallthrough
		case streamRead:
			neededInSize := zds.nextSrcSizeToDecompressWithInputSize(uint64(len(input) - ip))
			if neededInSize == 0 {
				zds.streamStage = streamInit
				someMoreWork = false
				break
			}
			if uint64(len(input)-ip) >= neededInSize {
				if r := zds.decompressContinueStream(input[ip:ip+int(neededInSize)], neededInSize); r < 0 {
					return 0, 0, r
				}
				ip += int(neededInSize)
				break
			}
			if ip == len(input) {
				someMoreWork = false
				break
			}
			zds.streamStage = streamLoad
			fallthrough
		case streamLoad:
			neededInSize := zds.nextSrcSizeToDecompress()
			toLoad := neededInSize - zds.inPos
			isSkipFrame := zds.isSkipFrame()
			var loadedSize uint64
			if isSkipFrame {
				loadedSize = minUint64(toLoad, uint64(len(input)-ip))
			} else {
				if toLoad > uint64(len(zds.inBuff))-zds.inPos {
					return 0, 0, errCorruption
				}
				loadedSize = uint64(limitCopy(zds.inBuff[zds.inPos:neededInSize], input[ip:]))
			}
			if loadedSize != 0 {
				ip += int(loadedSize)
				zds.inPos += loadedSize
			}
			if loadedSize < toLoad {
				someMoreWork = false
				break
			}
			zds.inPos = 0
			var src []byte
			if !isSkipFrame {
				src = zds.inBuff[:neededInSize]
			}
			if r := zds.decompressContinueStream(src, neededInSize); r < 0 {
				return 0, 0, r
			}
		case streamFlush:
			toFlushSize := zds.outEnd - zds.outStart
			flushedSize := limitCopy(output[op:], zds.outBuff[zds.outStart:zds.outEnd])
			op += flushedSize
			zds.outStart += flushedSize
			if flushedSize == toFlushSize {
				zds.streamStage = streamRead
				if uint64(len(zds.outBuff)) < zds.fParams.frameContentSize &&
					zds.outStart+int(zds.fParams.blockSizeMax) > len(zds.outBuff) {
					zds.outStart = 0
					zds.outEnd = 0
				}
				break
			}
			someMoreWork = false
		default:
			return 0, 0, errGeneric
		}
	}
	if ip == 0 && op == 0 {
		zds.noForwardProgress++
		if zds.noForwardProgress >= noForwardProgressMax {
			if op == len(output) {
				return ip, op, errNoForwardProgressDestFull
			}
			if ip == len(input) {
				return ip, op, errNoForwardProgressInputEmpty
			}
		}
	} else {
		zds.noForwardProgress = 0
	}
	nextSrcSizeHint := zds.nextSrcSizeToDecompress()
	if nextSrcSizeHint == 0 {
		if zds.outEnd == zds.outStart {
			if zds.hostageByte {
				if ip >= len(input) {
					zds.streamStage = streamRead
					return ip, op, 1
				}
				ip++
			}
			return ip, op, 0
		}
		if !zds.hostageByte {
			ip--
			zds.hostageByte = true
		}
		return ip, op, 1
	}
	if zds.nextInputType() == nitBlock {
		nextSrcSizeHint += blockHeaderSize
	}
	nextSrcSizeHint -= zds.inPos
	if nextSrcSizeHint > uint64(^uint(0)>>1) {
		nextSrcSizeHint = uint64(^uint(0) >> 1)
	}
	return ip, op, int(nextSrcSizeHint)
}
