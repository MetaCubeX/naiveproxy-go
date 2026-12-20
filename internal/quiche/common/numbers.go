// Copyright 2017 The Abseil Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// Go translation of third_party/abseil-cpp/absl/strings/numbers.{h,cc}
// in NaiveProxy v154.0.8037.49-5.

package common

import "math"

// SimpleAtod for StructuredHeaderParser::ReadNumber. Its validated
// substring is unsigned, nonempty, contains no whitespace and has no
// more than three fractional digits. Other from_chars formats, numeric
// overflow and underflow cannot occur on this path.
func simpleAtod(str string, out *float64) bool {
	*out = 0
	str = stripASCIIWhitespace(str)
	if str == "" {
		return false
	}
	end := fromCharsImpl(str, out)
	if end == 0 {
		return false
	}
	if end != len(str) {
		return false
	}
	return true
}

// Only the decimal int32, int64 and uint64 specializations are used by
// QUICHE. The C++ lookup table for min/base and max/base reduces to the
// corresponding division by the constant 10.
func safeParseSignAndBase(text *string, negative *bool) bool {
	start, end := 0, len(*text)
	for start < end && asciiIsSpace((*text)[start]) {
		start++
	}
	for start < end && asciiIsSpace((*text)[end-1]) {
		end--
	}
	if start >= end {
		return false
	}
	*negative = (*text)[start] == '-'
	if *negative || (*text)[start] == '+' {
		start++
		if start >= end {
			return false
		}
	}
	*text = (*text)[start:end]
	return true
}

func safeParsePositiveInt[T int32 | int64 | uint64](text string, out *T, vmax T) bool {
	var value T
	vmaxOverBase := vmax / 10
	for start := 0; start < len(text); start++ {
		digit := T(asciiToInt[text[start]])
		if digit >= 10 {
			*out = value
			return false
		}
		if value > vmaxOverBase {
			*out = vmax
			return false
		}
		value *= 10
		if value > vmax-digit {
			*out = vmax
			return false
		}
		value += digit
	}
	*out = value
	return true
}

func safeParseNegativeInt[T int32 | int64](text string, out *T, vmin T) bool {
	var value T
	// Go signed division truncates toward zero. The C++03 correction
	// for a positive vmin % base never applies.
	vminOverBase := vmin / 10
	for start := 0; start < len(text); start++ {
		digit := T(asciiToInt[text[start]])
		if digit >= 10 {
			*out = value
			return false
		}
		if value < vminOverBase {
			*out = vmin
			return false
		}
		value *= 10
		if value < vmin+digit {
			*out = vmin
			return false
		}
		value -= digit
	}
	*out = value
	return true
}

func safeIntInternal[T int32 | int64](text string, out *T, vmin, vmax T) bool {
	*out = 0
	var negative bool
	if !safeParseSignAndBase(&text, &negative) {
		return false
	}
	if !negative {
		return safeParsePositiveInt(text, out, vmax)
	}
	return safeParseNegativeInt(text, out, vmin)
}

func safeUintInternal(text string, out *uint64) bool {
	*out = 0
	var negative bool
	if !safeParseSignAndBase(&text, &negative) || negative {
		return false
	}
	return safeParsePositiveInt(text, out, math.MaxUint64)
}

// safeStrtoiBase is instantiated only for base 10. Go gives us the
// destination's exact type, so the per-width helpers can write directly
// through it instead of casting the result from a temporary.
func safeStrtoiBase[T int32 | int64 | uint64](s string, out *T) bool {
	switch value := any(out).(type) {
	case *int64:
		return safeIntInternal(s, value, math.MinInt64, math.MaxInt64)
	case *int32:
		return safeIntInternal(s, value, math.MinInt32, math.MaxInt32)
	case *uint64:
		return safeUintInternal(s, value)
	default:
		panic("unsupported SimpleAtoi integer")
	}
}

// SimpleAtoi preserves the parsed prefix on a bad digit and the nearest
// limit on overflow.
func SimpleAtoi[T int32 | int64 | uint64](str string, out *T) bool {
	return safeStrtoiBase(str, out)
}
