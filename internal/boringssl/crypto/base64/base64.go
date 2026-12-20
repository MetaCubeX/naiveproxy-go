// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/base64/base64.cc and include/openssl/base64.h
// at ac39ea6853833c1f18fd23614091d11855e71752.

// Package base64 encodes and decodes the Base64 values used in PEM data.
package base64

import (
	"math"
	"math/bits"
)

// crypto/internal.h uses crypto_word_t for the mask operations.
func constantTimeMSBW(a uint) uint { return 0 - (a >> (bits.UintSize - 1)) }

func constantTimeIsZeroW(a uint) uint { return constantTimeMSBW(^a & (a - 1)) }

func constantTimeEqW(a, b uint) uint { return constantTimeIsZeroW(a ^ b) }

func constantTimeEq8(a, b byte) byte { return byte(constantTimeEqW(uint(a), uint(b))) }

func constantTimeSelect8(mask, a, b byte) byte { return mask&a | ^mask&b }

func constantTimeLTArgs8(a, b byte) byte {
	aw := uint(a)
	bw := uint(b)
	return byte(constantTimeMSBW(aw - bw))
}

func constantTimeInRange8(a, min, max byte) byte {
	a -= min
	return constantTimeLTArgs8(a, max-min+1)
}

func convBin2ASCII(a byte) byte {
	a &= 0x3f
	ret := constantTimeSelect8(constantTimeEq8(a, 62), '+', '/')
	ret = constantTimeSelect8(constantTimeLTArgs8(a, 62), a-52+'0', ret)
	ret = constantTimeSelect8(constantTimeLTArgs8(a, 52), a-26+'a', ret)
	ret = constantTimeSelect8(constantTimeLTArgs8(a, 26), a+'A', ret)
	return ret
}

// EncodedLength includes the trailing NUL written by EncodeBlock.
func EncodedLength(out *int, n int) bool {
	if n < 0 || n+2 < n {
		return false
	}
	n += 2
	n /= 3
	if ((n << 2) >> 2) != n {
		return false
	}
	n <<= 2
	if n+1 < n {
		return false
	}
	n++
	*out = n
	return true
}

type EncodeCtx struct {
	dataUsed                  int
	data                      [48]byte
	eofSeen, errorEncountered bool
}

func (c *EncodeCtx) EncodeInit() { *c = EncodeCtx{} }

func (c *EncodeCtx) EncodeUpdate(out []byte, outLen *int, in []byte) {
	total := 0
	*outLen = 0
	if len(in) == 0 {
		return
	}
	if len(c.data)-c.dataUsed > len(in) {
		copy(c.data[c.dataUsed:], in)
		c.dataUsed += len(in)
		return
	}
	if c.dataUsed != 0 {
		todo := len(c.data) - c.dataUsed
		copy(c.data[c.dataUsed:], in[:todo])
		in = in[todo:]
		encoded := EncodeBlock(out, c.data[:])
		c.dataUsed = 0
		out = out[encoded:]
		out[0] = '\n'
		out = out[1:]
		out[0] = 0
		total = encoded + 1
	}
	for len(in) >= len(c.data) {
		encoded := EncodeBlock(out, in[:len(c.data)])
		in = in[len(c.data):]
		out = out[encoded:]
		out[0] = '\n'
		out = out[1:]
		out[0] = 0
		if total+encoded+1 < total {
			*outLen = 0
			return
		}
		total += encoded + 1
	}
	if len(in) != 0 {
		copy(c.data[:], in)
	}
	c.dataUsed = len(in)
	if total > math.MaxInt32 {
		total = 0
	}
	*outLen = total
}

func (c *EncodeCtx) EncodeFinal(out []byte, outLen *int) {
	if c.dataUsed == 0 {
		*outLen = 0
		return
	}
	n := EncodeBlock(out, c.data[:c.dataUsed])
	out[n] = '\n'
	n++
	out[n] = 0
	c.dataUsed = 0
	*outLen = n
}

func EncodeBlock(dst, src []byte) int {
	ret := 0
	for len(src) != 0 {
		if len(src) >= 3 {
			v := uint32(src[0])<<16 | uint32(src[1])<<8 | uint32(src[2])
			dst[0] = convBin2ASCII(byte(v >> 18))
			dst[1] = convBin2ASCII(byte(v >> 12))
			dst[2] = convBin2ASCII(byte(v >> 6))
			dst[3] = convBin2ASCII(byte(v))
			src = src[3:]
		} else {
			v := uint32(src[0]) << 16
			if len(src) == 2 {
				v |= uint32(src[1]) << 8
			}
			dst[0] = convBin2ASCII(byte(v >> 18))
			dst[1] = convBin2ASCII(byte(v >> 12))
			if len(src) == 1 {
				dst[2] = '='
			} else {
				dst[2] = convBin2ASCII(byte(v >> 6))
			}
			dst[3] = '='
			src = nil
		}
		dst = dst[4:]
		ret += 4
	}
	dst[0] = 0
	return ret
}

func DecodedLength(out *int, n int) bool {
	if n < 0 || n%4 != 0 {
		return false
	}
	*out = n / 4 * 3
	return true
}

func (c *EncodeCtx) DecodeInit() { *c = EncodeCtx{} }

func asciiToBin(a byte) byte {
	upper := constantTimeInRange8(a, 'A', 'Z')
	lower := constantTimeInRange8(a, 'a', 'z')
	digit := constantTimeInRange8(a, '0', '9')
	plus := constantTimeEq8(a, '+')
	slash := constantTimeEq8(a, '/')
	equals := constantTimeEq8(a, '=')
	var ret byte
	ret |= upper & (a - 'A')
	ret |= lower & (a - 'a' + 26)
	ret |= digit & (a - '0' + 52)
	ret |= plus & 62
	ret |= slash & 63
	valid := upper | lower | digit | plus | slash | equals
	ret |= ^valid
	return ret
}

func decodeQuad(out []byte, n *int, in []byte) bool {
	a, b, c, d := asciiToBin(in[0]), asciiToBin(in[1]), asciiToBin(in[2]), asciiToBin(in[3])
	if a == 255 || b == 255 || c == 255 || d == 255 {
		return false
	}
	v := uint32(a)<<18 | uint32(b)<<12 | uint32(c)<<6 | uint32(d)
	padding := (constantTimeEq8(in[0], '=') & 8) | (constantTimeEq8(in[1], '=') & 4) | (constantTimeEq8(in[2], '=') & 2) | (constantTimeEq8(in[3], '=') & 1)
	switch padding {
	case 0:
		*n = 3
		out[0] = byte(v >> 16)
		out[1] = byte(v >> 8)
		out[2] = byte(v)
	case 1:
		*n = 2
		out[0] = byte(v >> 16)
		out[1] = byte(v >> 8)
	case 3:
		*n = 1
		out[0] = byte(v >> 16)
	default:
		return false
	}
	return true
}

func (c *EncodeCtx) DecodeUpdate(out []byte, outLen *int, in []byte) int {
	*outLen = 0
	if c.errorEncountered {
		return -1
	}
	bytesOut := 0
	for _, b := range in {
		switch b {
		case ' ', '\t', '\r', '\n':
			continue
		}
		if c.eofSeen {
			c.errorEncountered = true
			return -1
		}
		c.data[c.dataUsed] = b
		c.dataUsed++
		if c.dataUsed == 4 {
			var n int
			if !decodeQuad(out, &n, c.data[:]) {
				c.errorEncountered = true
				return -1
			}
			c.dataUsed = 0
			bytesOut += n
			out = out[n:]
			if n < 3 {
				c.eofSeen = true
			}
		}
	}
	if bytesOut > math.MaxInt32 {
		c.errorEncountered = true
		*outLen = 0
		return -1
	}
	*outLen = bytesOut
	if c.eofSeen {
		return 0
	}
	return 1
}

func (c *EncodeCtx) DecodeFinal(outLen *int) int {
	*outLen = 0
	if c.errorEncountered || c.dataUsed != 0 {
		return -1
	}
	return 1
}

func DecodeBase64(out []byte, outLen *int, in []byte) bool {
	*outLen = 0
	if len(in)%4 != 0 {
		return false
	}
	var maxLen int
	if !DecodedLength(&maxLen, len(in)) || len(out) < maxLen {
		return false
	}
	bytesOut := 0
	for i := 0; i < len(in); i += 4 {
		var n int
		if !decodeQuad(out, &n, in[i:]) {
			return false
		}
		bytesOut += n
		out = out[n:]
		if n != 3 && i != len(in)-4 {
			return false
		}
	}
	*outLen = bytesOut
	return true
}

func DecodeBlock(dst, src []byte) int {
	for len(src) > 0 {
		if src[0] != ' ' && src[0] != '\t' {
			break
		}
		src = src[1:]
	}
	for len(src) > 0 {
		switch src[len(src)-1] {
		case ' ', '\t', '\r', '\n':
			src = src[:len(src)-1]
			continue
		}
		break
	}
	var n int
	if !DecodedLength(&n, len(src)) || n > math.MaxInt32 || len(dst) < n || !DecodeBase64(dst[:n], &n, src) {
		return -1
	}
	for n%3 != 0 {
		dst[n] = 0
		n++
	}
	return n
}
