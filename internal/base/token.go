// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/token.{h,cc} in NaiveProxy v154.0.8037.49-5.

package base

import (
	"encoding/binary"
	"errors"
)

// Token stores the high and low words in the order used by base::Token.
type Token [2]uint64

func (t Token) isZero() bool { return t[0] == 0 && t[1] == 0 }

func (t Token) Less(other Token) bool {
	if t[0] != other[0] {
		return t[0] < other[0]
	}
	return t[1] < other[1]
}

func CreateRandomToken() (Token, error) {
	var raw [16]byte
	if err := randBytes(nil, raw[:]); err != nil {
		return Token{}, err
	}
	// RandBytes fills the two native words in the pinned AArch64 build.
	token := Token{binary.LittleEndian.Uint64(raw[:8]), binary.LittleEndian.Uint64(raw[8:])}
	if token.isZero() {
		return token, errors.New("base: empty random token")
	}
	return token, nil
}
