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
// Go translation of third_party/abseil-cpp/absl/numeric/int128.h
// in NaiveProxy v154.0.8037.49-5.

package common

import "math/bits"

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
