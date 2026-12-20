// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/adapter/header_validator.cc in NaiveProxy v154.0.8037.49-5.

package http2

const http2HeaderNameAllowedChars = "!#$%&'*+-.0123456789" +
	"^_`abcdefghijklmnopqrstuvwxyz|~"

type charMap [256]bool

func buildValidCharMap(validChars string) charMap {
	var chars charMap
	for i := 0; i < len(validChars); i++ {
		chars[validChars[i]] = true
	}
	return chars
}

func allCharsInMap(str string, chars *charMap) bool {
	for i := 0; i < len(str); i++ {
		if !chars[str[i]] {
			return false
		}
	}
	return true
}

var validHeaderNameChars = buildValidCharMap(http2HeaderNameAllowedChars)

// The caller handles a pseudo-header's leading colon.
func IsValidHeaderName(name string) bool {
	return allCharsInMap(name, &validHeaderNameChars)
}
