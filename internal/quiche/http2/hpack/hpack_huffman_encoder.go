// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/huffman/hpack_huffman_encoder.cc in NaiveProxy v154.0.8037.49-5.

package hpack

import "math"

func HuffmanSize(plain string) int {
	var bits uint64
	for i := 0; i < len(plain); i++ {
		c := plain[i]
		bits += uint64(huffmanCodeLengths[c])
	}
	result := (bits + 7) / 8
	if result > math.MaxUint32 || result > math.MaxInt {
		return len(plain)
	}
	return int(result)
}

// HuffmanEncode follows the default path of this revision.
// hpack_huffman_encoder_64bit_accumulator defaults to false.
func HuffmanEncode(input string, encodedSize int, output *[]byte) {
	originalSize := len(*output)
	finalSize := originalSize + encodedSize
	*output = append(*output, make([]byte, encodedSize+4)...)
	first := (*output)[originalSize:]
	var bitCounter uint
	for i := 0; i < len(input); i++ {
		c := input[i]
		code := uint64(huffmanLeftCodes[c]) << (8 - bitCounter%8)
		current := first[bitCounter/8:]
		bitCounter += uint(huffmanCodeLengths[c])
		current[0] |= byte(code >> 32)
		current[1] |= byte(code >> 24)
		if code&0xff0000 == 0 {
			continue
		}
		current[2] |= byte(code >> 16)
		if code&0xff00 == 0 {
			continue
		}
		current[3] |= byte(code >> 8)
		current[4] |= byte(code)
	}
	if bitCounter%8 != 0 {
		first[encodedSize-1] |= 0xff >> (bitCounter & 7)
	}
	*output = (*output)[:finalSize]
}
