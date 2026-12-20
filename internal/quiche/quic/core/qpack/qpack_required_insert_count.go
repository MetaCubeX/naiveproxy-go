// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_required_insert_count.{h,cc} in NaiveProxy v154.0.8037.49-5.

package qpack

import "math"

func EncodeRequiredInsertCount(requiredInsertCount, maxEntries uint64) uint64 {
	if requiredInsertCount == 0 {
		return 0
	}
	return requiredInsertCount%(2*maxEntries) + 1
}

func DecodeRequiredInsertCount(encodedRequiredInsertCount, maxEntries, totalNumberOfInserts uint64, requiredInsertCount *uint64) bool {
	if encodedRequiredInsertCount == 0 {
		*requiredInsertCount = 0
		return true
	}
	if encodedRequiredInsertCount > 2*maxEntries {
		return false
	}
	*requiredInsertCount = encodedRequiredInsertCount - 1
	currentWrapped := totalNumberOfInserts % (2 * maxEntries)
	if currentWrapped >= *requiredInsertCount+maxEntries {
		*requiredInsertCount += 2 * maxEntries
	} else if currentWrapped+maxEntries < *requiredInsertCount {
		currentWrapped += 2 * maxEntries
	}
	if *requiredInsertCount > math.MaxUint64-totalNumberOfInserts {
		return false
	}
	*requiredInsertCount += totalNumberOfInserts
	if currentWrapped >= *requiredInsertCount {
		return false
	}
	*requiredInsertCount -= currentWrapped
	return true
}
