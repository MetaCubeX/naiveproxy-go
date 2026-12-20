// Copyright 2020 The Abseil Authors.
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
// Go translation of third_party/abseil-cpp/absl/strings/internal/str_format/float_conversion.cc
// in NaiveProxy v154.0.8037.49-5. Only the "%#.3f" conversion used by
// StructuredHeaderSerializer::WriteBareItem is instantiated.

package common

import (
	"math"
	"math/bits"
)

func multiplyBy10WithCarry(v *uint64, carry byte) byte {
	high, low := bits.Mul64(10, *v)
	low, c := bits.Add64(low, uint64(carry), 0)
	*v = low
	return byte(high + c)
}

func divideBy10WithCarry(v *uint64, carry byte) byte {
	const divisor = 10
	const chunkQuotient = (1 << 63) / (divisor / 2)
	const chunkRemainder = 1<<64 - chunkQuotient*divisor
	carryU64 := uint64(carry)
	mod := *v % divisor
	nextCarry := chunkRemainder*carryU64 + mod
	*v = *v/divisor + carryU64*chunkQuotient + nextCarry/divisor
	return byte(nextCarry % divisor)
}

func roundUp(buffer []byte, p int) {
	for buffer[p] == '9' || buffer[p] == '.' {
		if buffer[p] == '9' {
			buffer[p] = '0'
		}
		p--
	}
	buffer[p]++
}

func roundToEven(buffer []byte, p int) {
	if buffer[p] == '.' {
		p--
	}
	if buffer[p]%2 == 1 {
		roundUp(buffer, p)
	}
}

func printIntegralDigitsFromRightFast(v uint64, buffer []byte, p int) int {
	for {
		p--
		buffer[p] = divideBy10WithCarry(&v, 0) + '0'
		if v == 0 {
			return p
		}
	}
}

func printFractionalDigitsFast(v uint64, buffer []byte, start, exp, precision int) int {
	p := start
	v <<= 64 - exp
	for precision > 0 {
		if v == 0 {
			return p
		}
		buffer[p] = multiplyBy10WithCarry(&v, 0) + '0'
		p++
		precision--
	}

	if v > 0x8000000000000000 {
		roundUp(buffer, p-1)
	} else if v == 0x8000000000000000 {
		roundToEven(buffer, p-1)
	}
	return p
}

// No width, sign or suffix is requested by the caller.
func finalPrint(dst, data []byte, trailingZeros int) []byte {
	n := copy(dst, data)
	for ; trailingZeros > 0; trailingZeros-- {
		dst[n] = '0'
		n++
	}
	return dst[:n]
}

func formatFFast(v uint64, exp int, dst []byte) []byte {
	const precision = 3
	const integralSize = 1 + 40 + 1
	var buffer [integralSize + 1 + 128]byte
	buffer[integralSize] = '.'
	integralDigitsEnd := integralSize
	fractionalDigitsStart := integralSize + 1

	exp = -exp
	integralDigitsStart := printIntegralDigitsFromRightFast(v>>exp, buffer[:], integralDigitsEnd)
	buffer[integralDigitsStart-1] = '0'
	fractionalDigitsEnd := printFractionalDigitsFast(v, buffer[:], fractionalDigitsStart, exp, precision)
	if buffer[integralDigitsStart-1] != '0' {
		integralDigitsStart--
	}

	size := fractionalDigitsEnd - integralDigitsStart
	return finalPrint(dst, buffer[integralDigitsStart:integralDigitsStart+size],
		precision-(fractionalDigitsEnd-fractionalDigitsStart))
}

func decompose(v float64) (uint64, int) {
	m, exp := math.Frexp(v)
	m = math.Ldexp(m, targetMantissaBits)
	exp -= targetMantissaBits
	return uint64(m), exp
}

// WriteBareItem handles the sign and rounds to thousandths first. Its
// magnitude is zero or in [0.001, 1e12), so the exponent after Decompose
// is always in [-62, -13]. FormatF only needs the uint64_t fractional path.
func formatStructuredDecimal(dst *[17]byte, value float64) []byte {
	mantissa, exp := decompose(value)
	return formatFFast(mantissa, exp, dst[:])
}
