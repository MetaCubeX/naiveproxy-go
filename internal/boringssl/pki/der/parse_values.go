// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/parse_values.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package der

import (
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/mem"
)

func parseBoolInternal(in Input, out *bool, relaxed bool) bool {
	if in.Size() != 1 {
		return false
	}
	data := NewByteReader(in)
	var b byte
	if !data.ReadOctet(&b) {
		return false
	}
	if b == 0 {
		*out = false
		return true
	}
	if b == 255 || relaxed {
		*out = true
		return true
	}
	return false
}

func decimalStringToUint[T uint8 | uint16](in *ByteReader, digits int, out *T) bool {
	var value T
	for i := 0; i < digits; i++ {
		var digit byte
		if !in.ReadOctet(&digit) {
			return false
		}
		if digit < '0' || digit > '9' {
			return false
		}
		value = value*10 + T(digit-'0')
	}
	*out = value
	return true
}

func validateGeneralizedTime(t GeneralizedTime) bool {
	if t.Month < 1 || t.Month > 12 {
		return false
	}
	if t.Day < 1 {
		return false
	}
	if t.Hours > 23 {
		return false
	}
	if t.Minutes > 59 {
		return false
	}
	// This PKI parser permits 60, unlike the CBS time functions.
	if t.Seconds > 60 {
		return false
	}
	switch t.Month {
	case 4, 6, 9, 11:
		if t.Day > 30 {
			return false
		}
	case 1, 3, 5, 7, 8, 10, 12:
		if t.Day > 31 {
			return false
		}
	case 2:
		if t.Year%4 == 0 && (t.Year%100 != 0 || t.Year%400 == 0) {
			if t.Day > 29 {
				return false
			}
		} else if t.Day > 28 {
			return false
		}
	default:
		panic("invalid month")
	}
	return true
}

func getUnsignedIntegerLength(in Input) int {
	reader := NewByteReader(in)
	var first byte
	if !reader.ReadOctet(&first) {
		return 0
	}
	if first == 0 && in.Size() > 1 {
		return in.Size() - 1
	}
	return in.Size()
}

func ParseBool(in Input, out *bool) bool        { return parseBoolInternal(in, out, false) }
func ParseBoolRelaxed(in Input, out *bool) bool { return parseBoolInternal(in, out, true) }

func IsValidInteger(in Input, negative *bool) bool {
	var c bs.CBS
	c.Init(in)
	var neg bool
	if !c.IsValidASN1Integer(&neg) {
		return false
	}
	*negative = neg
	return true
}

func ParseUint64(in Input, out *uint64) bool {
	var negative bool
	if !IsValidInteger(in, &negative) || negative {
		return false
	}
	if getUnsignedIntegerLength(in) > 8 {
		return false
	}
	r := NewByteReader(in)
	var b byte
	var v uint64
	for r.ReadOctet(&b) {
		v <<= 8
		v |= uint64(b)
	}
	*out = v
	return true
}

func ParseUint8(in Input, out *uint8) bool {
	var v uint64
	if !ParseUint64(in, &v) {
		return false
	}
	if v > 255 {
		return false
	}
	*out = uint8(v)
	return true
}

type BitString struct {
	bytes      Input
	unusedBits uint8
}

func NewBitString(bytes Input, unused uint8) BitString {
	if unused >= 8 || unused != 0 && bytes.Empty() || !bytes.Empty() && bytes.Back()&((1<<unused)-1) != 0 {
		panic("invalid bit string")
	}
	return BitString{bytes, unused}
}

func (b BitString) Bytes() Input      { return b.bytes }
func (b BitString) UnusedBits() uint8 { return b.unusedBits }

func (b BitString) AssertsBit(index uint) bool {
	byteIndex := index / 8
	if byteIndex >= uint(b.bytes.Size()) {
		return false
	}
	bitIndexInByte := 7 - (index - byteIndex*8)
	v := b.bytes[byteIndex]
	return v&(1<<bitIndexInByte) != 0
}

func ParseBitString(in Input) (BitString, bool) {
	r := NewByteReader(in)
	var unused byte
	if !r.ReadOctet(&unused) {
		return BitString{}, false
	}
	if unused > 7 {
		return BitString{}, false
	}
	var bytes Input
	if !r.ReadBytes(r.BytesLeft(), &bytes) {
		return BitString{}, false
	}
	if unused > 0 {
		if bytes.Empty() {
			return BitString{}, false
		}
		last := bytes.Back()
		mask := byte(255 >> (8 - unused))
		if mask&last != 0 {
			return BitString{}, false
		}
	}
	return NewBitString(bytes, unused), true
}

type GeneralizedTime struct {
	Year                                uint16
	Month, Day, Hours, Minutes, Seconds uint8
}

func (t GeneralizedTime) InUTCTimeRange() bool { return t.Year >= 1950 && t.Year < 2050 }

func (t GeneralizedTime) Less(rhs GeneralizedTime) bool {
	if t.Year != rhs.Year {
		return t.Year < rhs.Year
	}
	if t.Month != rhs.Month {
		return t.Month < rhs.Month
	}
	if t.Day != rhs.Day {
		return t.Day < rhs.Day
	}
	if t.Hours != rhs.Hours {
		return t.Hours < rhs.Hours
	}
	if t.Minutes != rhs.Minutes {
		return t.Minutes < rhs.Minutes
	}
	return t.Seconds < rhs.Seconds
}

func (t GeneralizedTime) Greater(rhs GeneralizedTime) bool      { return rhs.Less(t) }
func (t GeneralizedTime) LessEqual(rhs GeneralizedTime) bool    { return !t.Greater(rhs) }
func (t GeneralizedTime) GreaterEqual(rhs GeneralizedTime) bool { return !t.Less(rhs) }

func ParseUTCTime(in Input, value *GeneralizedTime) bool {
	r := NewByteReader(in)
	var t GeneralizedTime
	if !decimalStringToUint(&r, 2, &t.Year) || !decimalStringToUint(&r, 2, &t.Month) || !decimalStringToUint(&r, 2, &t.Day) ||
		!decimalStringToUint(&r, 2, &t.Hours) || !decimalStringToUint(&r, 2, &t.Minutes) || !decimalStringToUint(&r, 2, &t.Seconds) {
		return false
	}
	var z byte
	if !r.ReadOctet(&z) || z != 'Z' || r.HasMore() {
		return false
	}
	if t.Year < 50 {
		t.Year += 2000
	} else {
		t.Year += 1900
	}
	if !validateGeneralizedTime(t) {
		return false
	}
	*value = t
	return true
}

func ParseGeneralizedTime(in Input, value *GeneralizedTime) bool {
	r := NewByteReader(in)
	var t GeneralizedTime
	if !decimalStringToUint(&r, 4, &t.Year) || !decimalStringToUint(&r, 2, &t.Month) || !decimalStringToUint(&r, 2, &t.Day) ||
		!decimalStringToUint(&r, 2, &t.Hours) || !decimalStringToUint(&r, 2, &t.Minutes) || !decimalStringToUint(&r, 2, &t.Seconds) {
		return false
	}
	var z byte
	if !r.ReadOctet(&z) || z != 'Z' || r.HasMore() {
		return false
	}
	if !validateGeneralizedTime(t) {
		return false
	}
	*value = t
	return true
}

func ParseIA5String(in Input, out *string) bool {
	for _, c := range in {
		if c > 127 {
			return false
		}
	}
	*out = string(in)
	return true
}

func ParseVisibleString(in Input, out *string) bool {
	for _, c := range in {
		if c < 32 || c > 126 {
			return false
		}
	}
	*out = string(in)
	return true
}

func ParsePrintableString(in Input, out *string) bool {
	for _, c := range in {
		if !(mem.IsAlpha(c) || c == ' ' || c >= '\'' && c <= ':' || c == '=' || c == '?') {
			return false
		}
	}
	*out = string(in)
	return true
}

func ParseTeletexStringAsLatin1(in Input, out *string) bool {
	*out = ""
	n := in.Size()
	for _, c := range in {
		if c > 127 {
			n++
		}
	}
	b := make([]byte, 0, n)
	for _, u := range in {
		if u <= 127 {
			b = append(b, u)
		} else {
			b = append(b, 0xc0|u>>6, 0x80|(u&0x3f))
		}
	}
	if len(b) != n {
		panic("inconsistent UTF-8 length")
	}
	*out = string(b)
	return true
}

func ParseUniversalString(in Input, out *string) bool {
	if in.Size()%4 != 0 {
		return false
	}
	var c bs.CBS
	c.Init(in)
	var b bs.CBB
	defer b.Cleanup()
	if !b.Init(in.Size()) {
		return false
	}
	for c.Len() != 0 {
		var u uint32
		if !c.GetUTF32BE(&u) || !b.AddUTF8(u) {
			return false
		}
	}
	*out = string(b.Data())
	return true
}

func ParseBmpString(in Input, out *string) bool {
	if in.Size()%2 != 0 {
		return false
	}
	var c bs.CBS
	c.Init(in)
	var b bs.CBB
	defer b.Cleanup()
	if !b.Init(in.Size()) {
		return false
	}
	for c.Len() != 0 {
		var u uint32
		if !c.GetUCS2BE(&u) || !b.AddUTF8(u) {
			return false
		}
	}
	*out = string(b.Data())
	return true
}
