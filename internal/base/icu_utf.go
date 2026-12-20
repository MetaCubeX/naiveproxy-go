// © 2016 and later: Unicode, Inc. and others.
// Copyright (C) 1999-2015, International Business Machines Corporation and others.
// See licenses/icu.txt.
// Go translation of base/third_party/icu/icu_utf.h in NaiveProxy v154.0.8037.49-5.

package base

const cbuSentinel = -1

func cbuIsSurrogate(c uint16) bool { return c&0xf800 == 0xd800 }

const (
	cbu8Lead3T1Bits = "\x20\x30\x30\x30\x30\x30\x30\x30\x30\x30\x30\x30\x30\x10\x30\x30"
	cbu8Lead4T1Bits = "\x00\x00\x00\x00\x00\x00\x00\x00\x1e\x0f\x0f\x0f\x00\x00\x00\x00"
)

func cbu8IsSingle(c rune) bool { return c&0x80 == 0 }

func cbu8Next(s string, i int) (rune, int) {
	return cbu8InternalNextOrSub(s, i, cbuSentinel)
}

// The macro tests and consumes the trail bytes from left to right.
// A failed check substitutes sub without consuming the rejected byte.
func cbu8InternalNextOrSub(s string, i int, sub rune) (rune, int) {
	c := rune(s[i])
	i++
	if cbu8IsSingle(c) {
		return c, i
	}
	if i == len(s) {
		return sub, i
	}
	var t byte
	if c >= 0xe0 {
		if c < 0xf0 {
			c &= 0xf
			t = s[i]
			if cbu8Lead3T1Bits[c]&(1<<(t>>5)) == 0 {
				return sub, i
			}
			t &= 0x3f
		} else {
			c -= 0xf0
			if c > 4 {
				return sub, i
			}
			t = s[i]
			if cbu8Lead4T1Bits[t>>4]&(1<<c) == 0 {
				return sub, i
			}
			c = c<<6 | rune(t&0x3f)
			i++
			if i == len(s) {
				return sub, i
			}
			t = s[i] - 0x80
			if t > 0x3f {
				return sub, i
			}
		}
		c = c<<6 | rune(t)
		i++
		if i == len(s) {
			return sub, i
		}
	} else {
		if c < 0xc2 {
			return sub, i
		}
		c &= 0x1f
	}
	t = s[i] - 0x80
	if t > 0x3f {
		return sub, i
	}
	return c<<6 | rune(t), i + 1
}

// The ICU append macros require an already validated code point.
func cbu8AppendUnsafe(s []byte, c rune) []byte {
	uc := uint32(c)
	if uc <= 0x7f {
		s = append(s, byte(uc))
	} else {
		if uc <= 0x7ff {
			s = append(s, byte(uc>>6|0xc0))
		} else {
			if uc <= 0xffff {
				s = append(s, byte(uc>>12|0xe0))
			} else {
				s = append(s, byte(uc>>18|0xf0))
				s = append(s, byte((uc>>12)&0x3f|0x80))
			}
			s = append(s, byte((uc>>6)&0x3f|0x80))
		}
		s = append(s, byte(uc&0x3f|0x80))
	}
	return s
}

func cbu16IsSingle(c uint16) bool        { return !cbuIsSurrogate(c) }
func cbu16IsLead(c uint16) bool          { return c&0xfc00 == 0xd800 }
func cbu16IsTrail(c uint16) bool         { return c&0xfc00 == 0xdc00 }
func cbu16IsSurrogate(c uint16) bool     { return cbuIsSurrogate(c) }
func cbu16IsSurrogateLead(c uint16) bool { return c&0x400 == 0 }
func cbu16GetSupplementary(lead, trail uint16) rune {
	const surrogateOffset = (0xd800 << 10) + 0xdc00 - 0x10000
	return (rune(lead) << 10) + rune(trail) - surrogateOffset
}

func cbu16AppendUnsafe(s []uint16, c rune) []uint16 {
	if uint32(c) <= 0xffff {
		s = append(s, uint16(c))
	} else {
		s = append(s, uint16((c>>10)+0xd7c0))
		s = append(s, uint16(c&0x3ff|0xdc00))
	}
	return s
}
