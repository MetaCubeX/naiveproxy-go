// Copyright (c) 2005, 2006 Nick Galbreath. See licenses/modp_b64.txt.
// Go translation of third_party/modp_b64/modp_b64.{h,cc} in NaiveProxy v154.0.8037.49-5.

// Package modp_b64 implements the encoder used by Chromium's Base64Encode.
package modp_b64

import "math"

// In Go the length of the output must fit in a signed int.
const MaxInputLen = (math.MaxInt - 1) / 4 * 3

func EncodeDataLen(n int) int { return (n + 2) / 3 * 4 }

// EncodeData writes into an EncodeDataLen(len(str))-byte destination.
func EncodeData(dest []byte, str string) int {
	i := 0
	p := 0
	var t1, t2, t3 byte

	if len(str) > 2 {
		for ; i < len(str)-2; i += 3 {
			t1, t2, t3 = str[i], str[i+1], str[i+2]
			dest[p] = e0[t1]
			dest[p+1] = e1[((t1&0x03)<<4)|((t2>>4)&0x0f)]
			dest[p+2] = e1[((t2&0x0f)<<2)|((t3>>6)&0x03)]
			dest[p+3] = e2[t3]
			p += 4
		}
	}
	switch len(str) - i {
	case 0:
	case 1:
		t1 = str[i]
		dest[p] = e0[t1]
		dest[p+1] = e1[(t1&0x03)<<4]
		dest[p+2] = charPad
		dest[p+3] = charPad
		p += 4
	default: // 2
		t1, t2 = str[i], str[i+1]
		dest[p] = e0[t1]
		dest[p+1] = e1[((t1&0x03)<<4)|((t2>>4)&0x0f)]
		dest[p+2] = e2[(t2&0x0f)<<2]
		dest[p+3] = charPad
		p += 4
	}
	return p
}
