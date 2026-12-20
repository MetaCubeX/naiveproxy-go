// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_index_conversions.{h,cc} in NaiveProxy v154.0.8037.49-5.

package qpack

import "math"

func AbsoluteIndexToEncoderStreamRelativeIndex(absoluteIndex, insertedEntryCount uint64) uint64 {
	return insertedEntryCount - absoluteIndex - 1
}

func AbsoluteIndexToRequestStreamRelativeIndex(absoluteIndex, base uint64) uint64 {
	return base - absoluteIndex - 1
}

func EncoderStreamRelativeIndexToAbsoluteIndex(relativeIndex, insertedEntryCount uint64, absoluteIndex *uint64) bool {
	if relativeIndex >= insertedEntryCount {
		return false
	}
	*absoluteIndex = insertedEntryCount - relativeIndex - 1
	return true
}

func RequestStreamRelativeIndexToAbsoluteIndex(relativeIndex, base uint64, absoluteIndex *uint64) bool {
	if relativeIndex >= base {
		return false
	}
	*absoluteIndex = base - relativeIndex - 1
	return true
}

func PostBaseIndexToAbsoluteIndex(postBaseIndex, base uint64, absoluteIndex *uint64) bool {
	if postBaseIndex >= math.MaxUint64-base {
		return false
	}
	*absoluteIndex = base + postBaseIndex
	return true
}
