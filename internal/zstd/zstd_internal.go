// Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/common/zstd_internal.h in NaiveProxy v154.0.8037.49-5.

package zstd

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func minUint64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

func bounded(min, value, max uint64) uint64 {
	result := minUint64(value, max)
	if result < min {
		return min
	}
	return result
}

const repNum = 3
const frameIDSize = 4

// The generated base tables have MaxLL+1, MaxML+1 and MaxOff+1 entries.
const (
	maxML     = uint32(len(mlBase) - 1)
	maxLL     = uint32(len(llBase) - 1)
	maxOff    = uint32(len(ofBase) - 1)
	maxSeq    = maxML // MAX(MaxLL, MaxML)
	mlFSELog  = 9
	llFSELog  = 9
	offFSELog = 8
	maxFSELog = mlFSELog // MAX(MLFSELog, LLFSELog, OffFSELog)
)

const (
	wildCopyOverlength = 32
	wildCopyVecLen     = 16
)

type overlap uint32

const (
	noOverlap overlap = iota
	overlapSrcBeforeDst
)

// wildCopy uses the same write-ahead allowance as ZSTD_wildcopy. The caller
// supplies the distance for matches since unrelated Go slices have no offset.
func wildCopy(dst, src []byte, length int, ovType overlap, diff int) {
	if ovType == overlapSrcBeforeDst && diff < wildCopyVecLen {
		for op := 0; ; {
			copy(dst[op:op+8], src[op:op+8])
			op += 8
			if op >= length {
				break
			}
		}
	} else {
		copy(dst[:16], src[:16])
		if 16 >= length {
			return
		}
		for op := 16; op < length; op += 32 {
			copy(dst[op:op+16], src[op:op+16])
			copy(dst[op+16:op+32], src[op+16:op+32])
		}
	}
}

func limitCopy(dst, src []byte) int {
	length := minInt(len(dst), len(src))
	if length > 0 {
		copy(dst[:length], src[:length])
	}
	return length
}
