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
// Go translation of third_party/abseil-cpp/absl/strings/ascii.{h,cc}
// in NaiveProxy v154.0.8037.49-5. Only the ToUpper=false specialization
// is used for HTTP field names.

package common

func asciiIsAlpha(c byte) bool { return propertyBits[c]&0x01 != 0 }
func asciiIsSpace(c byte) bool { return propertyBits[c]&0x08 != 0 }
func asciiIsDigit(c byte) bool { return c >= '0' && c <= '9' }
func asciiIsPrint(c byte) bool { return c >= 32 && c < 127 }
func asciiIsUpper(c byte) bool { return c >= 'A' && c <= 'Z' }
func asciiIsLower(c byte) bool { return c >= 'a' && c <= 'z' }

func asciiInAZRange(c byte) bool {
	const scharMin = -128
	const sub = 'A' - scharMin
	const threshold = scharMin + 26
	u := c - sub
	return int8(u) < threshold
}

func asciiInAZRangeNaive(c byte) bool {
	const a, z = 'A', 'Z'
	return a <= c && c <= z
}

func asciiStrCaseFoldImpl(dst []byte, src string, naive bool) {
	const asciiCaseBitFlip = 'a' ^ 'A'
	for i := 0; i < len(src); i++ {
		v := src[i]
		if naive {
			if asciiInAZRangeNaive(v) {
				v ^= asciiCaseBitFlip
			}
		} else if asciiInAZRange(v) {
			v ^= asciiCaseBitFlip
		}
		dst[i] = v
	}
}

func asciiStrCaseFold(dst []byte, src string) {
	if len(src) < 16 {
		asciiStrCaseFoldImpl(dst, src, true)
	} else {
		asciiStrCaseFoldImpl(dst, src, false)
	}
}

func asciiStrToLower(s string) string {
	result := make([]byte, len(s))
	asciiStrCaseFold(result, s)
	return string(result)
}

func stripLeadingASCIIWhitespace(str string) string {
	it := 0
	for it < len(str) && asciiIsSpace(str[it]) {
		it++
	}
	return str[it:]
}

func stripTrailingASCIIWhitespace(str string) string {
	it := len(str)
	for it > 0 && asciiIsSpace(str[it-1]) {
		it--
	}
	return str[:it]
}

func stripASCIIWhitespace(str string) string {
	return stripTrailingASCIIWhitespace(stripLeadingASCIIWhitespace(str))
}
