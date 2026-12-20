// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/varint/hpack_varint_encoder.cc in NaiveProxy v154.0.8037.49-5.

package hpack

func EncodeVarint(highBits, prefixLength uint8, varint uint64, output *[]byte) {
	prefixMask := uint8(1<<prefixLength - 1)
	if varint < uint64(prefixMask) {
		firstByte := highBits | uint8(varint)
		*output = append(*output, firstByte)
		return
	}
	firstByte := highBits | prefixMask
	*output = append(*output, firstByte)
	varint -= uint64(prefixMask)
	for varint >= 128 {
		*output = append(*output, 0x80|byte(varint%128))
		varint >>= 7
	}
	*output = append(*output, byte(varint))
}
