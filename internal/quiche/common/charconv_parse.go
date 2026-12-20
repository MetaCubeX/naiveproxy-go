// Copyright 2018 The Abseil Authors.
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
// Go translation of third_party/abseil-cpp/absl/strings/internal/charconv_parse.cc
// in NaiveProxy v154.0.8037.49-5.

package common

const decimalMantissaDigitsMax = 19

// StructuredHeaderParser::ReadNumber has consumed any sign and limited
// this decimal to 12 digits before the point and 3 after it. There are no
// dropped digits, explicit exponents, hex numbers, infinities or NaNs.
type parsedFloat struct {
	mantissa uint64
	exponent int
	end      int
}

func consumeDigits(input string, begin, maxDigits int, out *uint64) int {
	originalBegin := begin
	for *out == 0 && begin < len(input) && input[begin] == '0' {
		begin++
	}
	accumulator := *out
	significantDigitsEnd := len(input)
	if len(input)-begin > maxDigits {
		significantDigitsEnd = begin + maxDigits
	}
	for begin < significantDigitsEnd && asciiIsDigit(input[begin]) {
		digit := uint64(input[begin] - '0')
		accumulator *= 10
		accumulator += digit
		begin++
	}
	*out = accumulator
	return begin - originalBegin
}

func parseFloat(input string) parsedFloat {
	var result parsedFloat
	begin := 0
	if begin == len(input) {
		return result
	}
	mantissaBegin := begin
	for begin < len(input) && input[begin] == '0' {
		begin++
	}
	var mantissa uint64
	exponentAdjustment := 0
	preDecimalDigits := consumeDigits(input, begin, decimalMantissaDigitsMax, &mantissa)
	begin += preDecimalDigits
	// ReadNumber's 15-digit limit excludes both DigitLimit and
	// MantissaDigitsMax overflow, even after the fractional part.
	digitsLeft := decimalMantissaDigitsMax - preDecimalDigits
	if begin < len(input) && input[begin] == '.' {
		begin++
		if mantissa == 0 {
			beginZeros := begin
			for begin < len(input) && input[begin] == '0' {
				begin++
			}
			zerosSkipped := begin - beginZeros
			exponentAdjustment -= zerosSkipped
		}
		postDecimalDigits := consumeDigits(input, begin, digitsLeft, &mantissa)
		begin += postDecimalDigits
		exponentAdjustment -= postDecimalDigits
	}
	if mantissaBegin == begin {
		return result
	}
	if begin-mantissaBegin == 1 && input[mantissaBegin] == '.' {
		return result
	}
	result.mantissa = mantissa
	// The caller passed no literal exponent. DigitMagnitude<10>() is 1.
	if result.mantissa > 0 {
		result.exponent = exponentAdjustment
	} else {
		result.exponent = 0
	}
	result.end = begin
	return result
}
