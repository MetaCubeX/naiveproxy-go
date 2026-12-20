// Copyright 2020 klzgrad <kizdiv@gmail.com>. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/tools/naive/naive_protocol.cc in NaiveProxy v154.0.8037.49-5.

package naive

type direction uint8

const (
	clientSide direction = iota
	serverSide
	numDirections
)

type paddingType uint8

const (
	paddingNone paddingType = iota
	paddingVariant1
)

const (
	paddingHeader            = "padding"
	paddingTypeRequestHeader = "padding-type-request"
	paddingTypeReplyHeader   = "padding-type-reply"
)

func parsePaddingType(str string) (paddingType, bool) {
	if str == "0" {
		return paddingNone, true
	} else if str == "1" {
		return paddingVariant1, true
	} else {
		return 0, false
	}
}

func (p paddingType) String() string {
	switch p {
	case paddingNone:
		return "0"
	case paddingVariant1:
		return "1"
	default:
		return ""
	}
}
