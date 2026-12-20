// Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/common/mem.h in NaiveProxy v154.0.8037.49-5.

package zstd

import "encoding/binary"

var le = binary.LittleEndian

func readLE24(src []byte) uint32 {
	return uint32(le.Uint16(src)) + (uint32(src[2]) << 16)
}

// ZSTD_memset in common/zstd_deps.h.
func memset(dst []byte, v byte) {
	for i := range dst {
		dst[i] = v
	}
}
