// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/strings/string_util.{h,cc} in NaiveProxy v154.0.8037.49-5.

package base

const WhitespaceASCII = "\t\v\f \n\r"

func ToLowerASCII(str string) string { return toLowerASCIIImpl(str) }

func EqualsCaseInsensitiveASCII(a, b string) bool {
	return equalsCaseInsensitiveASCIIT(a, b)
}

type TrimPositions uint8

const (
	TrimNone     TrimPositions = 0
	TrimLeading  TrimPositions = 1 << 0
	TrimTrailing TrimPositions = 1 << 1
	TrimAll                    = TrimLeading | TrimTrailing
)

func TrimWhitespaceASCII(input string, positions TrimPositions) string {
	return trimStringPieceT(input, WhitespaceASCII, positions&TrimLeading != 0, positions&TrimTrailing != 0)
}

func isStringASCII[S string | []uint16](str S) bool {
	return doIsStringASCII(str)
}

type CompareCase uint8

const (
	Sensitive CompareCase = iota
	InsensitiveASCII
)

func StartsWith(str, searchFor string, caseSensitivity CompareCase) bool {
	return startsWithT(str, searchFor, caseSensitivity)
}

func IsASCIIWhitespace(c byte) bool {
	for i := 0; i < len(WhitespaceASCII); i++ {
		if WhitespaceASCII[i] == c {
			return true
		}
	}
	return false
}

func IsASCIIAlpha(c byte) bool {
	return ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z')
}

func IsASCIIDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func IsHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'F' || c >= 'a' && c <= 'f'
}

// HexDigitToInt assumes c has already passed IsHexDigit.
func HexDigitToInt(c byte) byte {
	if c >= '0' && c <= '9' {
		return c - '0'
	}
	if c >= 'A' && c <= 'F' {
		return c - 'A' + 10
	}
	return c - 'a' + 10
}
