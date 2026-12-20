// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/rand_util.cc in NaiveProxy v154.0.8037.49-5.

package base

import (
	"encoding/binary"
	"io"
	"math"
)

// RandUint64 reads a little-endian word as in the reference AArch64 build.
func RandUint64(source io.Reader) (uint64, error) {
	var number [8]byte
	if err := randBytes(source, number[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(number[:]), nil
}

func RandIntInclusive(source io.Reader, min, max int) (int, error) {
	if min > max {
		panic("invalid random interval")
	}
	rangeSize := uint64(max) - uint64(min) + 1
	value, err := randGenerator(source, rangeSize)
	if err != nil {
		return 0, err
	}
	result := int(int64(min) + int64(value))
	return result, nil
}

func randGenerator(source io.Reader, rangeSize uint64) (uint64, error) {
	maxAcceptableValue := (uint64(math.MaxUint64)/rangeSize)*rangeSize - 1
	var value uint64
	for {
		var err error
		value, err = RandUint64(source)
		if err != nil {
			return 0, err
		}
		if value <= maxAcceptableValue {
			break
		}
	}
	return value % rangeSize, nil
}
