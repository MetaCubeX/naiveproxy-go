// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/strings/string_number_conversions_internal.h in NaiveProxy v154.0.8037.49-5.

package base

import "math/bits"

// The decimal conversions used here accept an int or an unsigned component.
// Reserve three characters per byte plus the sign of the widest input.
func intToStringT[I int | uint32](value I) string {
	const outputBufSize = 3*(bits.UintSize/8) + 1
	var outbuf [outputBufSize]byte
	res := uint64(value)
	if value < 0 {
		// UnsignedAbs also accepts the smallest signed integer.
		res = -res
	}

	write := len(outbuf)
	for {
		digit := byte(res%10 + '0')
		write--
		outbuf[write] = digit
		res /= 10
		if res == 0 {
			break
		}
	}
	if value < 0 {
		write--
		outbuf[write] = '-'
	}
	return string(outbuf[write:])
}

// HTTP and Version use the base-10, single-byte specializations.
func charToDigit(c byte) (byte, bool) {
	if c >= '0' && c < '0'+10 {
		return c - '0', true
	}
	return 0, false
}

type stringToNumberParser struct {
	min, max int64
}

type stringToNumberResult struct {
	value int64
	valid bool
}

func (p stringToNumberParser) invoke(input string, negative bool) stringToNumberResult {
	var value int64
	if len(input) == 0 {
		return stringToNumberResult{value, false}
	}
	for current := 0; current < len(input); current++ {
		newDigit, ok := charToDigit(input[current])
		if !ok {
			return stringToNumberResult{value, false}
		}
		if current != 0 {
			var result stringToNumberResult
			if negative {
				result = p.negativeCheckBounds(value, newDigit)
			} else {
				result = p.positiveCheckBounds(value, newDigit)
			}
			if !result.valid {
				return result
			}
			value *= 10
		}
		// Negative::Increment accumulates directly in the negative range
		// so that the minimum signed value is representable.
		if negative {
			value -= int64(newDigit)
		} else {
			value += int64(newDigit)
		}
	}
	return stringToNumberResult{value, true}
}

func (p stringToNumberParser) positiveCheckBounds(value int64, newDigit byte) stringToNumberResult {
	if value > p.max/10 || (value == p.max/10 && int64(newDigit) > p.max%10) {
		return stringToNumberResult{p.max, false}
	}
	return stringToNumberResult{value, true}
}

func (p stringToNumberParser) negativeCheckBounds(value int64, newDigit byte) stringToNumberResult {
	if value < p.min/10 || (value == p.min/10 && int64(newDigit) > 0-p.min%10) {
		return stringToNumberResult{p.min, false}
	}
	return stringToNumberResult{value, true}
}

func stringToNumber(input string, parser stringToNumberParser) stringToNumberResult {
	hasLeadingWhitespace := false
	begin := 0
	for begin != len(input) && IsASCIIWhitespace(input[begin]) {
		hasLeadingWhitespace = true
		begin++
	}
	if begin != len(input) && input[begin] == '-' {
		if parser.min == 0 { // Unsigned types reject even "-0".
			return stringToNumberResult{0, false}
		}
		result := parser.invoke(input[begin+1:], true)
		result.valid = result.valid && !hasLeadingWhitespace
		return result
	}
	if begin != len(input) && input[begin] == '+' {
		begin++
	}
	result := parser.invoke(input[begin:], false)
	result.valid = result.valid && !hasLeadingWhitespace
	return result
}

// StringToIntImpl always assigns the output, including a partial or
// saturated value on failure. The two Go results preserve that contract.
func stringToIntImpl[T int | uint32 | int64](input string, parser stringToNumberParser) (T, bool) {
	result := stringToNumber(input, parser)
	return T(result.value), result.valid
}
