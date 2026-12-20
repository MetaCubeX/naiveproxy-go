// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/strings/escape.cc in NaiveProxy v154.0.8037.49-5.

package base

import "strings"

func unescapeUnsignedByteAtIndex(escapedText string, index int) (byte, bool) {
	if index+2 >= len(escapedText) {
		return 0, false
	}
	if escapedText[index] != '%' {
		return 0, false
	}
	mostSigDigit := escapedText[index+1]
	leastSigDigit := escapedText[index+2]
	if IsHexDigit(mostSigDigit) && IsHexDigit(leastSigDigit) {
		return HexDigitToInt(mostSigDigit)*16 + HexDigitToInt(leastSigDigit), true
	}
	return 0, false
}

// Identity decoding uses UnescapeRule::NORMAL. A '+' is a literal plus.
func unescapeBinaryURLComponent(escapedText string) string {
	if strings.IndexByte(escapedText, '%') < 0 {
		return escapedText
	}
	unescapedText := make([]byte, len(escapedText))
	outputIndex := 0
	for i := 0; i < len(escapedText); {
		if b, ok := unescapeUnsignedByteAtIndex(escapedText, i); ok {
			unescapedText[outputIndex] = b
			outputIndex++
			i += 3
			continue
		}
		unescapedText[outputIndex] = escapedText[i]
		outputIndex++
		i++
	}
	return string(unescapedText[:outputIndex])
}

// The URL identity path sets fail_on_path_separators to false.
func UnescapeBinaryURLComponentSafe(escapedText string) (string, bool) {
	var illegalEncodedBytes [256]bool
	for c := 0; c < 0x20; c++ {
		illegalEncodedBytes[c] = true
	}
	if containsEncodedBytes(escapedText, &illegalEncodedBytes) {
		return "", false
	}
	return unescapeBinaryURLComponent(escapedText), true
}

func containsEncodedBytes(escapedText string, bytes *[256]bool) bool {
	for i := 0; i < len(escapedText); {
		if b, ok := unescapeUnsignedByteAtIndex(escapedText, i); ok {
			if bytes[b] {
				return true
			}
			i += 3
			continue
		}
		i++
	}
	return false
}
