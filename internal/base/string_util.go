// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/strings/string_util.{h,cc}, base/strings/string_util_internal.h and base/strings/string_util_impl_helpers.h in NaiveProxy v154.0.8037.49-5.

package base

import (
	"encoding/binary"
	"math/bits"
)

const WhitespaceASCII = "\t\v\f \n\r"

func toLowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

// EqualsCaseInsensitiveASCIIT uses ranges::equal with ToLowerASCII on both sides.
func EqualsCaseInsensitiveASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if toLowerASCII(a[i]) != toLowerASCII(b[i]) {
			return false
		}
	}
	return true
}

func LowerASCII(str string) string {
	ret := make([]byte, 0, len(str))
	for i := 0; i < len(str); i++ {
		ret = append(ret, toLowerASCII(str[i]))
	}
	return string(ret)
}

func StartsWithCaseInsensitiveASCII(str, searchFor string) bool {
	return len(str) >= len(searchFor) && EqualsCaseInsensitiveASCII(str[:len(searchFor)], searchFor)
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

// DoIsStringASCII tests 16 machine words at a time. Typed loads handle
// unaligned input. On 32-bit hosts the upper half stays zero for both masks.
func isStringASCII[S string | []uint16](characters S) bool {
	if len(characters) == 0 {
		return true
	}
	narrow, isNarrow := any(characters).(string)
	wide, _ := any(characters).([]uint16)
	charsPerWord := bits.UintSize / 8
	nonASCIIBitMask := uint64(0x8080808080808080)
	if !isNarrow {
		charsPerWord /= 2
		nonASCIIBitMask = 0xff80ff80ff80ff80
	}

	word := func(i int) uint64 {
		if isNarrow {
			var buf [bits.UintSize / 8]byte
			copy(buf[:], narrow[i:i+len(buf)])
			if bits.UintSize == 64 {
				return binary.LittleEndian.Uint64(buf[:])
			}
			return uint64(binary.LittleEndian.Uint32(buf[:]))
		}
		v := uint64(wide[i]) | uint64(wide[i+1])<<16
		if bits.UintSize == 64 {
			v |= uint64(wide[i+2])<<32 | uint64(wide[i+3])<<48
		}
		return v
	}

	const batchCount = 16
	end := len(characters)
	i := 0
	var allCharBits uint64
	for i <= end-batchCount*charsPerWord {
		allCharBits = 0
		for j := 0; j < batchCount; j++ {
			allCharBits |= word(i)
			i += charsPerWord
		}
		if allCharBits&nonASCIIBitMask != 0 {
			return false
		}
	}

	allCharBits = 0
	for i <= end-charsPerWord {
		allCharBits |= word(i)
		i += charsPerWord
	}
	for ; i < end; i++ {
		if isNarrow {
			allCharBits |= uint64(narrow[i])
		} else {
			allCharBits |= uint64(wide[i])
		}
	}
	return allCharBits&nonASCIIBitMask == 0
}
