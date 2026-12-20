// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/strings/string_number_conversions.{h,cc} in NaiveProxy v154.0.8037.49-5.

package base

import "math"

func NumberToString[I int | uint32](value I) string {
	return intToStringT(value)
}

// StringToInt uses Chromium's 32-bit int on every Go target. The value
// remains available on failure, including the saturated overflow result
// used by HttpResponseHeaders::ParseStatus.
func StringToInt(input string) (int, bool) {
	return stringToIntImpl[int](input, stringToNumberParser{math.MinInt32, math.MaxInt32})
}

func StringToUint(input string) (uint32, bool) {
	return stringToIntImpl[uint32](input, stringToNumberParser{0, math.MaxUint32})
}

func StringToInt64(input string) (int64, bool) {
	return stringToIntImpl[int64](input, stringToNumberParser{math.MinInt64, math.MaxInt64})
}

func AppendHexEncodedByte(b byte, output []byte, uppercase bool) []byte {
	const hexCharsUpper = "0123456789ABCDEF"
	const hexCharsLower = "0123456789abcdef"
	hexChars := hexCharsUpper
	if !uppercase {
		hexChars = hexCharsLower
	}
	return append(output, hexChars[b>>4], hexChars[b&0xf])
}
