// Copyright 2018 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/bytestring/unicode.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package bytestring

func isValidCodePoint(v uint32) bool {
	if v > 0x10ffff || v&0xfffe == 0xfffe || (v >= 0xfdd0 && v <= 0xfdef) || (v >= 0xd800 && v <= 0xdfff) {
		return false
	}
	return true
}

func bottomBits(n uint) byte { return byte(1<<n - 1) }
func topBits(n uint) byte    { return ^bottomBits(8 - n) }

func (c *CBS) GetUTF8(out *uint32) bool {
	var x byte
	if !c.GetU8(&x) {
		return false
	}
	if x <= 0x7f {
		*out = uint32(x)
		return true
	}
	var v, lower uint32
	var n int
	if x&topBits(3) == topBits(2) {
		v = uint32(x & bottomBits(5))
		n = 1
		lower = 0x80
	} else if x&topBits(4) == topBits(3) {
		v = uint32(x & bottomBits(4))
		n = 2
		lower = 0x800
	} else if x&topBits(5) == topBits(4) {
		v = uint32(x & bottomBits(3))
		n = 3
		lower = 0x10000
	} else {
		return false
	}
	for i := 0; i < n; i++ {
		if !c.GetU8(&x) || x&topBits(2) != topBits(1) {
			return false
		}
		v <<= 6
		v |= uint32(x & bottomBits(6))
	}
	if !isValidCodePoint(v) || v < lower {
		return false
	}
	*out = v
	return true
}

func (c *CBS) GetLatin1(out *uint32) bool {
	var x byte
	if !c.GetU8(&x) {
		return false
	}
	*out = uint32(x)
	return true
}

func (c *CBS) GetUCS2BE(out *uint32) bool {
	var x uint16
	if !c.GetU16(&x) || !isValidCodePoint(uint32(x)) {
		return false
	}
	*out = uint32(x)
	return true
}

func (c *CBS) GetUTF32BE(out *uint32) bool { return c.GetU32(out) && isValidCodePoint(*out) }

func GetUTF8Len(u uint32) int {
	if u <= 0x7f {
		return 1
	}
	if u <= 0x7ff {
		return 2
	}
	if u <= 0xffff {
		return 3
	}
	return 4
}

func (b *CBB) AddUTF8(u uint32) bool {
	if !isValidCodePoint(u) {
		return false
	}
	if u <= 0x7f {
		return b.AddU8(byte(u))
	}
	if u <= 0x7ff {
		return b.AddU8(topBits(2)|byte(u>>6)) && b.AddU8(topBits(1)|(byte(u)&bottomBits(6)))
	}
	if u <= 0xffff {
		return b.AddU8(topBits(3)|byte(u>>12)) && b.AddU8(topBits(1)|(byte(u>>6)&bottomBits(6))) && b.AddU8(topBits(1)|(byte(u)&bottomBits(6)))
	}
	if u <= 0x10ffff {
		return b.AddU8(topBits(4)|byte(u>>18)) &&
			b.AddU8(topBits(1)|(byte(u>>12)&bottomBits(6))) &&
			b.AddU8(topBits(1)|(byte(u>>6)&bottomBits(6))) &&
			b.AddU8(topBits(1)|(byte(u)&bottomBits(6)))
	}
	return false
}

func (b *CBB) AddLatin1(u uint32) bool { return u <= 0xff && b.AddU8(byte(u)) }

func (b *CBB) AddUCS2BE(u uint32) bool {
	return u <= 0xffff && isValidCodePoint(u) && b.AddU16(uint16(u))
}

func (b *CBB) AddUTF32BE(u uint32) bool { return isValidCodePoint(u) && b.AddU32(u) }
