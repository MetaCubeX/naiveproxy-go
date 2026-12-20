// Copyright 2016 The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/common/quiche_text_utils.h in NaiveProxy v154.0.8037.49-5.

package common

const (
	longestExpectedHeaderName = 37
	cacheLineSize             = 64
	headerNameInlineStorage   = (longestExpectedHeaderName + cacheLineSize - 1) / cacheLineSize * cacheLineSize
)

// StringPieceCaseHash folds keys for QUICHE's case-insensitive maps and sets.
// Go hashes and compares the folded bytes when indexing a map.
type StringPieceCaseHash struct {
	inline [headerNameInlineStorage]byte
}

// Key borrows the inline buffer until the next call. A map insertion
// copies the key into an immutable string.
func (h *StringPieceCaseHash) Key(data string) []byte {
	var lower []byte
	if len(data) <= len(h.inline) {
		lower = h.inline[:len(data)]
	} else {
		lower = make([]byte, len(data))
	}
	for i := 0; i < len(data); i++ {
		c := data[i]
		if c >= 'A' && c <= 'Z' {
			c |= 32
		}
		lower[i] = c
	}
	return lower
}

// ToLower folds ASCII letters and leaves non-ASCII bytes unchanged.
func ToLower(data string) string { return asciiStrToLower(data) }

func ContainsUpperCase(data string) bool {
	for i := 0; i < len(data); i++ {
		if asciiIsUpper(data[i]) {
			return true
		}
	}
	return false
}

func IsAllDigits(data string) bool {
	for i := 0; i < len(data); i++ {
		if !asciiIsDigit(data[i]) {
			return false
		}
	}
	return true
}
