// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/version.cc in NaiveProxy v154.0.8037.49-5.

package base

import "strings"

func parseVersionNumbers(versionStr string, parsed *[]uint32) bool {
	numbers := SplitStringPiece(versionStr, ".", KeepWhitespace, SplitWantAll)
	if len(numbers) == 0 {
		return false
	}

	for i, number := range numbers {
		if strings.HasPrefix(number, "+") {
			return false
		}

		num, ok := StringToUint(number)
		if !ok {
			return false
		}

		// Only the first component rejects leading zeros.
		if i == 0 && NumberToString(num) != number {
			return false
		}
		*parsed = append(*parsed, num)
	}
	return true
}

func compareVersionComponents(components1, components2 []uint32) int {
	count := len(components1)
	if len(components2) < count {
		count = len(components2)
	}
	for i := 0; i < count; i++ {
		if components1[i] > components2[i] {
			return 1
		}
		if components1[i] < components2[i] {
			return -1
		}
	}
	if len(components1) > len(components2) {
		for i := count; i < len(components1); i++ {
			if components1[i] > 0 {
				return 1
			}
		}
	} else if len(components1) < len(components2) {
		for i := count; i < len(components2); i++ {
			if components2[i] > 0 {
				return -1
			}
		}
	}
	return 0
}

type Version []uint32

func NewVersion(versionStr string) Version {
	var parsed []uint32
	if !parseVersionNumbers(versionStr, &parsed) {
		return nil
	}
	return parsed
}

func (v Version) IsValid() bool { return len(v) != 0 }

func (v Version) CompareTo(other Version) int {
	return compareVersionComponents(v, other)
}
