// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_tag.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"encoding/binary"
	"encoding/hex"
)

func quicTagToString(tag uint32) string {
	if tag == 0 {
		return "0"
	}
	var chars [4]byte
	ascii := true
	origTag := tag
	for i := range chars {
		chars[i] = byte(tag)
		if (chars[i] == 0 || chars[i] == 0xff) && i == len(chars)-1 {
			chars[i] = ' '
		}
		if chars[i] < 0x20 || chars[i] > 0x7e {
			ascii = false
			break
		}
		tag >>= 8
	}
	if ascii {
		return string(chars[:])
	}
	binary.LittleEndian.PutUint32(chars[:], origTag)
	return hex.EncodeToString(chars[:])
}

func MakeQuicTag(a, b, c, d uint8) uint32 {
	return uint32(a) | uint32(b)<<8 | uint32(c)<<16 | uint32(d)<<24
}
