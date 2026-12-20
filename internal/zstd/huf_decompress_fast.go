// Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/decompress/huf_decompress.c in NaiveProxy v154.0.8037.49-5.

package zstd

import "math/bits"

type hufDecompressFastArgs struct {
	ip, op [4]int
	bits   [4]uint64
	oend   int
	iend   [4]int
}

func initFastDStream(src []byte) uint64 {
	lastByte := src[7]
	var bitsConsumed uint32
	if lastByte != 0 {
		bitsConsumed = 8 - highbit32(uint32(lastByte))
	}
	value := le.Uint64(src) | 1
	return value << bitsConsumed
}

func (args *hufDecompressFastArgs) init(dst, src []byte, dtLog uint32) int {
	istart := src
	dstSize, srcSize := len(dst), len(src)
	if dstSize == 0 {
		return 0
	}
	if srcSize < 10 {
		return errCorruption
	}
	if dtLog != hufFastTableLog {
		return 0
	}

	length1 := int(le.Uint16(istart))
	length2 := int(le.Uint16(istart[2:]))
	length3 := int(le.Uint16(istart[4:]))
	length4 := srcSize - (length1 + length2 + length3 + 6)
	args.iend[0] = 6
	args.iend[1] = args.iend[0] + length1
	args.iend[2] = args.iend[1] + length2
	args.iend[3] = args.iend[2] + length3
	// A negative difference here corresponds to size_t underflow in C.
	if length1 < 8 || length2 < 8 || length3 < 8 || uint(length4) < 8 {
		return 0
	}
	if uint(length4) > uint(srcSize) {
		return errCorruption
	}
	args.ip[0] = args.iend[1] - 8
	args.ip[1] = args.iend[2] - 8
	args.ip[2] = args.iend[3] - 8
	args.ip[3] = srcSize - 8
	args.op[0] = 0
	args.op[1] = args.op[0] + (dstSize+3)/4
	args.op[2] = args.op[1] + (dstSize+3)/4
	args.op[3] = args.op[2] + (dstSize+3)/4
	if args.op[3] >= dstSize {
		return 0
	}

	for i := range args.bits {
		args.bits[i] = initFastDStream(src[args.ip[i]:])
	}
	args.oend = dstSize
	return 1
}

func (args *hufDecompressFastArgs) initRemainingDStream(bit *bitDStream, src []byte, stream, segmentEnd int) int {
	if args.op[stream] > segmentEnd {
		return errCorruption
	}
	if args.ip[stream] < args.iend[stream]-8 {
		return errCorruption
	}
	bit.bitContainer = le.Uint64(src[args.ip[stream]:])
	bit.bitsConsumed = uint32(bits.TrailingZeros64(args.bits[stream]))
	bit.src = src
	bit.ptr = args.ip[stream]
	return 0
}

func (t *hufDTable) decompress4X1UsingDTableInternalFastCLoop(args *hufDecompressFastArgs, dst, src []byte) {
	streamBits := args.bits
	ip := args.ip
	op := args.op
	oend := args.oend
loop:
	for {
		oiters := (oend - op[3]) / 5
		iiters := ip[0] / 7
		iters := minInt(oiters, iiters)
		olimit := op[3] + iters*5
		if op[3] == olimit {
			break loop
		}
		for stream := 1; stream < 4; stream++ {
			if ip[stream] < ip[stream-1] {
				break loop
			}
		}
		for op[3] < olimit {
			for symbol := 0; symbol < 5; symbol++ {
				for stream := 0; stream < 4; stream++ {
					index := streamBits[stream] >> 53
					entry := le.Uint16(t.table[2*index:])
					streamBits[stream] <<= entry & 0x3f
					dst[op[stream]+symbol] = byte(entry >> 8)
				}
			}
			for stream := 0; stream < 4; stream++ {
				ctz := bits.TrailingZeros64(streamBits[stream])
				nbBits := ctz & 7
				nbBytes := ctz >> 3
				op[stream] += 5
				ip[stream] -= nbBytes
				streamBits[stream] = le.Uint64(src[ip[stream]:]) | 1
				streamBits[stream] <<= nbBits
			}
		}
	}
	args.bits = streamBits
	args.ip = ip
	args.op = op
}

func (t *hufDTable) decompress4X1UsingDTableInternalFast(dst, cSrc []byte) int {
	oend := len(dst)
	var args hufDecompressFastArgs
	ret := args.init(dst, cSrc, uint32(t.tableLog))
	if ret < 0 {
		return ret
	}
	if ret == 0 {
		return 0
	}
	t.decompress4X1UsingDTableInternalFastCLoop(&args, dst, cSrc)

	segmentSize := (len(dst) + 3) / 4
	segmentEnd := 0
	for i := 0; i < 4; i++ {
		var bit bitDStream
		if segmentSize <= oend-segmentEnd {
			segmentEnd += segmentSize
		} else {
			segmentEnd = oend
		}
		if ret := args.initRemainingDStream(&bit, cSrc, i, segmentEnd); ret < 0 {
			return ret
		}
		args.op[i] += t.decodeStreamX1(dst[args.op[i]:segmentEnd], &bit)
		if args.op[i] != segmentEnd {
			return errCorruption
		}
	}
	return len(dst)
}

func (t *hufDTable) decompress4X2UsingDTableInternalFastCLoop(args *hufDecompressFastArgs, dst, src []byte) {
	streamBits := args.bits
	ip := args.ip
	op := args.op
	oend := [4]int{op[1], op[2], op[3], args.oend}
loop:
	for {
		iters := ip[0] / 7
		for stream := 0; stream < 4; stream++ {
			oiters := (oend[stream] - op[stream]) / 10
			iters = minInt(oiters, iters)
		}
		olimit := op[3] + iters*5
		if op[3] == olimit {
			break loop
		}
		for stream := 1; stream < 4; stream++ {
			if ip[stream] < ip[stream-1] {
				break loop
			}
		}
		// HUF_4X2_4WAY is the AArch64 loop.
		for op[3] < olimit {
			for symbol := 0; symbol < 5; symbol++ {
				for stream := 0; stream < 4; stream++ {
					index := streamBits[stream] >> 53
					entry := le.Uint32(t.table[4*index:])
					le.PutUint16(dst[op[stream]:], uint16(entry))
					streamBits[stream] <<= (entry >> 16) & 0x3f
					op[stream] += int(entry >> 24)
				}
			}
			for stream := 0; stream < 4; stream++ {
				ctz := bits.TrailingZeros64(streamBits[stream])
				nbBits := ctz & 7
				nbBytes := ctz >> 3
				ip[stream] -= nbBytes
				streamBits[stream] = le.Uint64(src[ip[stream]:]) | 1
				streamBits[stream] <<= nbBits
			}
		}
	}
	args.bits = streamBits
	args.ip = ip
	args.op = op
}

func (t *hufDTable) decompress4X2UsingDTableInternalFast(dst, cSrc []byte) int {
	oend := len(dst)
	var args hufDecompressFastArgs
	ret := args.init(dst, cSrc, uint32(t.tableLog))
	if ret < 0 {
		return ret
	}
	if ret == 0 {
		return 0
	}
	t.decompress4X2UsingDTableInternalFastCLoop(&args, dst, cSrc)

	segmentSize := (len(dst) + 3) / 4
	segmentEnd := 0
	for i := 0; i < 4; i++ {
		var bit bitDStream
		if segmentSize <= oend-segmentEnd {
			segmentEnd += segmentSize
		} else {
			segmentEnd = oend
		}
		if ret := args.initRemainingDStream(&bit, cSrc, i, segmentEnd); ret < 0 {
			return ret
		}
		args.op[i] += t.decodeStreamX2(dst[args.op[i]:segmentEnd], &bit)
		if args.op[i] != segmentEnd {
			return errCorruption
		}
	}
	return len(dst)
}
