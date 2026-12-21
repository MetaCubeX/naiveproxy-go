// Copyright 2017-2018 The Abseil Authors.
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
// Go translation of third_party/abseil-cpp/absl/strings/charconv.cc
// and the absl/numeric/int128.h operations used by the decimal conversion
// in NaiveProxy v154.0.8037.49-5.

package common

import (
	"math"
	"math/bits"
	"runtime"
)

// FloatTraits<double> for structured field decimals. The sign is applied
// by ReadNumber. Every nonzero input is a normal binary64 value.
const (
	bitPackFloats      = runtime.GOARCH == "amd64" // ABSL_BIT_PACK_FLOATS
	targetExponentBits = 11
	targetMantissaBits = 53
	minNormalExponent  = -1074
	exponentBias       = 1023
	eiselLemireMask    = 0x1ff
	eiselLemireShift   = 9
)

// FloatTraits<double>::Make. ReadNumber strips the sign before SimpleAtod.
func makeDouble(mantissa uint64, exponent int) float64 {
	if !bitPackFloats {
		return math.Ldexp(float64(mantissa), exponent)
	}
	const mantissaMask = 1<<(targetMantissaBits-1) - 1
	var dbl uint64
	if mantissa > mantissaMask {
		dbl += uint64(exponent+exponentBias+targetMantissaBits-1) << 52
		mantissa &= mantissaMask
	}
	dbl += mantissa
	return math.Float64frombits(dbl)
}

func power10Mantissa(n int) uint64 {
	return power10MantissaHighTable[n-power10TableMinInclusive]
}

func power10Exponent(n int) int { return (217706 * n >> 16) - 63 }

func power10Exact(n int) bool { return n >= 0 && n <= 27 }

type calculatedFloat struct {
	mantissa uint64
	exponent int
}

// The Abseil decimal parser and formatter only multiply 64-bit factors,
// add a single word, and shift the product by less than one word.
type uint128 struct {
	high, low uint64
}

func multiply64(a, b uint64) uint128 {
	high, low := bits.Mul64(a, b)
	return uint128{high, low}
}

func (v *uint128) add64(word uint64) {
	var carry uint64
	v.low, carry = bits.Add64(v.low, word, 0)
	v.high += carry
}

func (v *uint128) shiftRight(amount int) {
	v.low = v.low>>amount | v.high<<(64-amount)
	v.high >>= amount
}

func bitWidth(value uint128) int {
	if value.high == 0 {
		return bits.Len64(value.low)
	}
	return 128 - bits.LeadingZeros64(value.high)
}

func normalizedShiftSize(mantissaWidth, binaryExponent int) int {
	normalShift := mantissaWidth - targetMantissaBits
	minimumShift := minNormalExponent - binaryExponent
	if normalShift < minimumShift {
		return minimumShift
	}
	return normalShift
}

func truncateToBitWidth(width int, value *uint128) int {
	currentBitWidth := bitWidth(*value)
	shift := currentBitWidth - width
	value.shiftRight(shift)
	return shift
}

func handleEdgeCase(input parsedFloat, value *float64) bool {
	if input.mantissa == 0 {
		*value = 0
		return true
	}
	return false
}

func encodeResult(calculated calculatedFloat, value *float64) {
	// The nonzero input is within the structured decimal bounds.
	*value = makeDouble(calculated.mantissa, calculated.exponent)
}

// The decimal mantissa has at most 50 bits. After multiplication by
// the normalized power of ten every shift is positive and less than 64.
func shiftRightAndRound(value uint128, shift int, inputExact bool, outputExact *bool) uint64 {
	*outputExact = true
	shiftMask := uint64(1)<<shift - 1
	halfwayPoint := uint64(1) << (shift - 1)
	shiftedBits := value.low & shiftMask
	value.shiftRight(shift)
	if shiftedBits > halfwayPoint {
		return value.low + 1
	}
	if shiftedBits == halfwayPoint {
		if value.low&1 == 1 || !inputExact {
			value.low++
		}
		return value.low
	}
	if !inputExact && shiftedBits == halfwayPoint-1 {
		*outputExact = false
	}
	return value.low
}

// MustRoundUp specializes BigUnsigned for the decimal path. Both sides of the
// midpoint comparison fit in uint64 since 2^54 * 5^3 < 2^64.
func mustRoundUp(guessMantissa uint64, guessExponent int, parsedDecimal parsedFloat) bool {
	// BigUnsigned::ReadFloatMantissa takes the already exact mantissa
	// and returns the parsed exponent when subrange_begin is null.
	exactMantissa, exactExponent := parsedDecimal.mantissa, parsedDecimal.exponent
	guessMantissa = guessMantissa*2 + 1
	guessExponent--
	lhs := exactMantissa
	// Only a truncated power of ten can require the midpoint test here.
	rhs := fiveToNth[-exactExponent]
	rhs *= guessMantissa
	if exactExponent > guessExponent {
		lhs <<= exactExponent - guessExponent
	} else {
		rhs <<= guessExponent - exactExponent
	}
	if lhs < rhs {
		return false
	}
	if lhs > rhs {
		return true
	}
	return guessMantissa&2 == 2
}

func calculatedFloatFromRawValues(mantissa uint64, exponent int) calculatedFloat {
	if mantissa == 1<<targetMantissaBits {
		mantissa >>= 1
		exponent++
	}
	return calculatedFloat{mantissa, exponent}
}

func calculateFromParsedDecimal(parsedDecimal parsedFloat) calculatedFloat {
	wideBinaryMantissa := multiply64(parsedDecimal.mantissa, power10Mantissa(parsedDecimal.exponent))
	binaryExponent := power10Exponent(parsedDecimal.exponent)
	var mantissaExact bool
	var mantissaWidth int
	if !power10Exact(parsedDecimal.exponent) {
		mantissaWidth = 63
		mantissaExact = false
		binaryExponent += truncateToBitWidth(mantissaWidth, &wideBinaryMantissa)
	} else {
		mantissaWidth = bitWidth(wideBinaryMantissa)
		mantissaExact = true
	}
	shift := normalizedShiftSize(mantissaWidth, binaryExponent)
	var resultExact bool
	binaryExponent += shift
	binaryMantissa := shiftRightAndRound(wideBinaryMantissa, shift, mantissaExact, &resultExact)
	if !resultExact {
		if mustRoundUp(binaryMantissa, binaryExponent, parsedDecimal) {
			binaryMantissa++
		}
	}
	return calculatedFloatFromRawValues(binaryMantissa, binaryExponent)
}

func eiselLemire(input parsedFloat, value *float64) bool {
	man := input.mantissa
	exp10 := input.exponent
	// FromCharsImpl has already limited exp10 to [-3, 0], inside
	// FloatTraits<double>'s range [-342, 309).
	clz := bits.LeadingZeros64(man)
	man <<= clz
	retExp2 := uint64((217706 * exp10 >> 16) + 64 + exponentBias - clz)

	x := multiply64(man, power10MantissaHighTable[exp10-power10TableMinInclusive])
	const high64Mask = eiselLemireMask
	if x.high&high64Mask == high64Mask && man > math.MaxUint64-x.low {
		y := multiply64(man, power10MantissaLowTable[exp10-power10TableMinInclusive])
		x.add64(y.high)
		if x.high&high64Mask == high64Mask && x.low+1 == 0 && man > math.MaxUint64-y.low {
			return false
		}
	}
	msb := x.high >> 63
	retMan := x.high >> (msb + eiselLemireShift)
	retExp2 -= 1 ^ msb
	if x.low == 0 && x.high&high64Mask == 0 && retMan&3 == 1 {
		return false
	}
	retMan += retMan & 1
	retMan >>= 1
	if retMan>>targetMantissaBits > 0 {
		retExp2++
	}
	const maxExp2 = (1 << targetExponentBits) - 1
	if retExp2-1 >= maxExp2-1 {
		return false
	}
	if !bitPackFloats {
		*value = makeDouble(retMan&0x000fffffffffffff|0x0010000000000000, int(retExp2)-exponentBias-52)
		return true
	}
	retBits := retExp2<<52 | retMan&0x000fffffffffffff
	*value = math.Float64frombits(retBits)
	return true
}

func fromCharsImpl(input string, value *float64) int {
	decimalParse := parseFloat(input)
	if decimalParse.end == 0 {
		return 0
	}
	// ReadNumber bounds these before calling SimpleAtod. Keep callers
	// outside that subset away from the shortened power tables and
	// the fixed-width specialization of MustRoundUp.
	if decimalParse.exponent < power10TableMinInclusive ||
		decimalParse.exponent > 0 || decimalParse.mantissa >= 1_000_000_000_000_000 {
		return 0
	}
	result := decimalParse.end
	if handleEdgeCase(decimalParse, value) {
		return result
	}
	if eiselLemire(decimalParse, value) {
		return result
	}
	calculated := calculateFromParsedDecimal(decimalParse)
	encodeResult(calculated, value)
	return result
}
