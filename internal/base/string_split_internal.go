// Copyright 2020 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/strings/string_split_internal.h in NaiveProxy v154.0.8037.49-5.

package base

import "strings"

func splitStringT(str, delimiter string, whitespace WhitespaceHandling, resultType SplitResult) []string {
	var result []string
	if str == "" {
		return result
	}

	start := 0
	for start != -1 {
		// string_view::find_first_of uses bytes, including non-UTF-8 values.
		end := start
		for end < len(str) && strings.IndexByte(delimiter, str[end]) < 0 {
			end++
		}

		var piece string
		if end == len(str) {
			piece = str[start:]
			start = -1
		} else {
			piece = str[start:end]
			start = end + 1
		}

		if whitespace == TrimWhitespace {
			piece = trimStringPieceT(piece, WhitespaceASCII, true, true)
		}
		if resultType == SplitWantAll || piece != "" {
			result = append(result, piece)
		}
	}
	return result
}

func splitStringUsingSubstrT(input, delimiter string, whitespace WhitespaceHandling, resultType SplitResult) []string {
	var result []string
	if delimiter == "" {
		result = append(result, input)
		return result
	}

	for beginIndex, endIndex := 0, 0; endIndex != -1; beginIndex = endIndex + len(delimiter) {
		endIndex = strings.Index(input[beginIndex:], delimiter)
		var term string
		if endIndex == -1 {
			term = input[beginIndex:]
		} else {
			endIndex += beginIndex
			term = input[beginIndex:endIndex]
		}
		if whitespace == TrimWhitespace {
			term = trimStringPieceT(term, WhitespaceASCII, true, true)
		}
		if resultType == SplitWantAll || term != "" {
			result = append(result, term)
		}
	}
	return result
}
