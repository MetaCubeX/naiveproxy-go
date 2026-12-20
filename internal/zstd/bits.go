// Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/common/bits.h in NaiveProxy v154.0.8037.49-5.

package zstd

import "math/bits"

func highbit32(val uint32) uint32 {
	return 31 - uint32(bits.LeadingZeros32(val))
}
