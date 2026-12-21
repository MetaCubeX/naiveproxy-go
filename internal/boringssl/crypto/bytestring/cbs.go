// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/bytestring/cbs.cc and include/openssl/bytestring.h
// at ac39ea6853833c1f18fd23614091d11855e71752.

// Package bytestring parses and builds length-prefixed byte strings and ASN.1
// values.
package bytestring

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"math"
	"math/bits"
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/asn1"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/mem"
)

// CBS is a non-owning cursor. Assignment copies its position, not its storage.
type CBS struct{ data []byte }

func (c *CBS) Init(data []byte) { c.data = data[:len(data):len(data)] }
func (c CBS) Data() []byte      { return c.data }
func (c CBS) Len() int          { return len(c.data) }

func (c *CBS) get(p *[]byte, n int) bool {
	if n < 0 || len(c.data) < n {
		return false
	}
	*p = c.data[:n:n]
	c.data = c.data[n:]
	return true
}

func (c *CBS) Skip(n int) bool {
	var dummy []byte
	return c.get(&dummy, n)
}

func (c CBS) Stow(out *[]byte) bool {
	*out = nil
	if c.Len() == 0 {
		return true
	}
	*out = mem.Memdup(c.data)
	return true
}

func (c CBS) Strdup(out *string) bool {
	*out = mem.Strndup(c.data)
	return true
}

func (c CBS) ContainsZeroByte() bool { return bytes.IndexByte(c.data, 0) >= 0 }

func (c CBS) MemEqual(data []byte) bool {
	if len(data) != c.Len() {
		return false
	}
	return subtle.ConstantTimeCompare(c.data, data) == 1
}

func (c *CBS) getU(out *uint64, n int) bool {
	var result uint64
	var data []byte
	if !c.get(&data, n) {
		return false
	}
	for _, b := range data {
		result <<= 8
		result |= uint64(b)
	}
	*out = result
	return true
}

func (c *CBS) GetU8(out *uint8) bool {
	var v []byte
	if !c.get(&v, 1) {
		return false
	}
	*out = v[0]
	return true
}

func (c *CBS) GetU16(out *uint16) bool {
	var v uint64
	if !c.getU(&v, 2) {
		return false
	}
	*out = uint16(v)
	return true
}

func (c *CBS) GetU16LE(out *uint16) bool {
	if !c.GetU16(out) {
		return false
	}
	*out = bits.ReverseBytes16(*out)
	return true
}

func (c *CBS) GetU24(out *uint32) bool {
	var v uint64
	if !c.getU(&v, 3) {
		return false
	}
	*out = uint32(v)
	return true
}

func (c *CBS) GetU32(out *uint32) bool {
	var v uint64
	if !c.getU(&v, 4) {
		return false
	}
	*out = uint32(v)
	return true
}

func (c *CBS) GetU32LE(out *uint32) bool {
	if !c.GetU32(out) {
		return false
	}
	*out = bits.ReverseBytes32(*out)
	return true
}

func (c *CBS) GetU48(out *uint64) bool { return c.getU(out, 6) }
func (c *CBS) GetU64(out *uint64) bool { return c.getU(out, 8) }

func (c *CBS) GetU64LE(out *uint64) bool {
	if !c.getU(out, 8) {
		return false
	}
	*out = bits.ReverseBytes64(*out)
	return true
}

func (c *CBS) GetLastU8(out *byte) bool {
	if c.Len() == 0 {
		return false
	}
	n := c.Len() - 1
	*out = c.data[n]
	c.data = c.data[:n:n]
	return true
}

func (c *CBS) GetBytes(out *CBS, n int) bool {
	var v []byte
	if !c.get(&v, n) {
		return false
	}
	out.Init(v)
	return true
}

func (c *CBS) CopyBytes(out []byte) bool {
	var v []byte
	if !c.get(&v, len(out)) {
		return false
	}
	copy(out, v)
	return true
}

func (c *CBS) getLengthPrefixed(out *CBS, lenLen int) bool {
	var n uint64
	if !c.getU(&n, lenLen) {
		return false
	}
	// The prefix is consumed even when the body is truncated.
	return c.GetBytes(out, int(n))
}

func (c *CBS) GetU8LengthPrefixed(out *CBS) bool  { return c.getLengthPrefixed(out, 1) }
func (c *CBS) GetU16LengthPrefixed(out *CBS) bool { return c.getLengthPrefixed(out, 2) }
func (c *CBS) GetU24LengthPrefixed(out *CBS) bool { return c.getLengthPrefixed(out, 3) }

func (c *CBS) GetUntilFirst(out *CBS, b byte) bool {
	split := bytes.IndexByte(c.data, b)
	if split < 0 {
		return false
	}
	return c.GetBytes(out, split)
}

func (c *CBS) GetUntilFirstOf(out *CBS, chars string) bool {
	chars, _, _ = strings.Cut(chars, "\x00")
	pos := 0
	for pos < c.Len() {
		b := c.data[pos]
		if b == 0 || strings.IndexByte(chars, b) < 0 {
			pos++
		} else {
			break
		}
	}
	if pos == c.Len() {
		return false
	}
	return c.GetBytes(out, pos)
}

func (c *CBS) GetUntilFirstNotOf(out *CBS, chars string) bool {
	chars, _, _ = strings.Cut(chars, "\x00")
	pos := 0
	for pos < c.Len() {
		b := c.data[pos]
		if b != 0 && strings.IndexByte(chars, b) >= 0 {
			pos++
		} else {
			break
		}
	}
	if pos == c.Len() {
		return false
	}
	return c.GetBytes(out, pos)
}

func (c *CBS) GetU64Decimal(out *uint64) bool {
	var v uint64
	seenDigit := false
	for c.Len() != 0 {
		b := c.data[0]
		if !mem.IsDigit(b) {
			break
		}
		c.Skip(1)
		if (v == 0 && seenDigit) ||
			v > math.MaxUint64/10 ||
			v*10 > math.MaxUint64-uint64(b-'0') {
			return false
		}
		v = v*10 + uint64(b-'0')
		seenDigit = true
	}
	*out = v
	return seenDigit
}

func (c *CBS) GetASN1OIDComponent(out *uint64) bool {
	var v uint64
	for {
		var b byte
		if !c.GetU8(&b) {
			return false
		}
		if v>>(64-7) != 0 {
			return false
		}
		if v == 0 && b == 0x80 {
			return false
		}
		v = (v << 7) | uint64(b&0x7f)
		if b&0x80 == 0 {
			break
		}
	}
	*out = v
	return true
}

type Tag uint32

const (
	TagShift            = 24
	Constructed     Tag = 0x20 << TagShift
	Universal       Tag = 0
	Application     Tag = 0x40 << TagShift
	ContextSpecific Tag = 0x80 << TagShift
	Private         Tag = 0xc0 << TagShift
	ClassMask       Tag = 0xc0 << TagShift
	TagNumberMask   Tag = 1<<(5+TagShift) - 1
	Boolean         Tag = 1
	Integer         Tag = 2
	BitString       Tag = 3
	OctetString     Tag = 4
	Null            Tag = 5
	Object          Tag = 6
	Enumerated      Tag = 10
	UTF8String      Tag = 12
	Sequence        Tag = 16 | Constructed
	Set             Tag = 17 | Constructed
	NumericString   Tag = 18
	PrintableString Tag = 19
	T61String       Tag = 20
	VideotexString  Tag = 21
	IA5String       Tag = 22
	UTCTime         Tag = 23
	GeneralizedTime Tag = 24
	GraphicString   Tag = 25
	VisibleString   Tag = 26
	GeneralString   Tag = 27
	UniversalString Tag = 28
	BMPString       Tag = 30
)

func (c *CBS) parseASN1Tag(out *Tag) bool {
	var tagByte byte
	if !c.GetU8(&tagByte) {
		return false
	}
	tag := (Tag(tagByte) & 0xe0) << TagShift
	tagNumber := Tag(tagByte & 0x1f)
	if tagNumber == 0x1f {
		var v uint64
		if !c.GetASN1OIDComponent(&v) || v > uint64(TagNumberMask) || v < 0x1f {
			return false
		}
		tagNumber = Tag(v)
	}
	tag |= tagNumber
	if tag&^Constructed == 0 {
		return false
	}
	*out = tag
	return true
}

func (c *CBS) getAnyASN1Element(out *CBS, outTag *Tag, outHeaderLen *int, berFound, indefinite *bool, berOK bool) bool {
	header := *c
	var throwaway CBS
	if out == nil {
		out = &throwaway
	}
	if berOK {
		*berFound = false
		*indefinite = false
	}
	var tag Tag
	if !header.parseASN1Tag(&tag) {
		return false
	}
	if outTag != nil {
		*outTag = tag
	}
	var lengthByte byte
	if !header.GetU8(&lengthByte) {
		return false
	}
	headerLen := c.Len() - header.Len()
	// Match the 64-bit size_t of the target build, including outHeaderLen
	// on invalid input. Check against the actual slice before converting to int.
	var length uint64
	if lengthByte&0x80 == 0 {
		length = uint64(lengthByte) + uint64(headerLen)
		if outHeaderLen != nil {
			*outHeaderLen = headerLen
		}
	} else {
		numBytes := int(lengthByte & 0x7f)
		var len64 uint64
		if berOK && tag&Constructed != 0 && numBytes == 0 {
			if outHeaderLen != nil {
				*outHeaderLen = headerLen
			}
			*berFound = true
			*indefinite = true
			return c.GetBytes(out, headerLen)
		}
		if numBytes == 0 || numBytes > 4 {
			return false
		}
		if !header.getU(&len64, numBytes) {
			return false
		}
		if len64 < 128 {
			if berOK {
				*berFound = true
			} else {
				return false
			}
		}
		if len64>>((numBytes-1)*8) == 0 {
			if berOK {
				*berFound = true
			} else {
				return false
			}
		}
		length = len64
		if length+uint64(headerLen)+uint64(numBytes) < length {
			return false
		}
		length += uint64(headerLen + numBytes)
		if outHeaderLen != nil {
			*outHeaderLen = headerLen + numBytes
		}
	}
	if length > uint64(c.Len()) {
		return false
	}
	return c.GetBytes(out, int(length))
}

func (c *CBS) GetAnyASN1(out *CBS, outTag *Tag) bool {
	var headerLen int
	if !c.GetAnyASN1Element(out, outTag, &headerLen) {
		return false
	}
	if out != nil && !out.Skip(headerLen) {
		return false
	}
	return true
}

func (c *CBS) GetAnyASN1Element(out *CBS, outTag *Tag, outHeaderLen *int) bool {
	return c.getAnyASN1Element(out, outTag, outHeaderLen, nil, nil, false)
}

func (c *CBS) GetAnyBERASN1Element(out *CBS, outTag *Tag, outHeaderLen *int, berFound, indefinite *bool) bool {
	var berFoundTemp bool
	if berFound == nil {
		berFound = &berFoundTemp
	}
	return c.getAnyASN1Element(out, outTag, outHeaderLen, berFound, indefinite, true)
}

func (c *CBS) getASN1(out *CBS, expected Tag, skip bool) bool {
	var headerLen int
	var tag Tag
	var throwaway CBS
	if out == nil {
		out = &throwaway
	}
	// The original checks the tag only after consuming the complete element.
	if !c.GetAnyASN1Element(out, &tag, &headerLen) || tag != expected {
		return false
	}
	if skip && !out.Skip(headerLen) {
		return false
	}
	return true
}

func (c *CBS) GetASN1(out *CBS, tag Tag) bool        { return c.getASN1(out, tag, true) }
func (c *CBS) GetASN1Element(out *CBS, tag Tag) bool { return c.getASN1(out, tag, false) }

func (c CBS) PeekAnyASN1Tag() Tag {
	var tag Tag
	if !c.parseASN1Tag(&tag) {
		return 0
	}
	return tag
}

func (c CBS) PeekASN1Tag(tag Tag) bool {
	actual := c.PeekAnyASN1Tag()
	return actual != 0 && actual == tag
}

func (c *CBS) GetASN1Uint64(out *uint64) bool { return c.GetASN1Uint64WithTag(out, Integer) }

func (c *CBS) GetASN1Uint64WithTag(out *uint64, tag Tag) bool {
	var b CBS
	if !c.GetASN1(&b, tag) || !b.IsUnsignedASN1Integer() {
		return false
	}
	*out = 0
	for _, x := range b.data {
		if *out>>56 != 0 {
			return false
		}
		*out <<= 8
		*out |= uint64(x)
	}
	return true
}

func (c *CBS) GetASN1Int64(out *int64) bool { return c.GetASN1Int64WithTag(out, Integer) }

func (c *CBS) GetASN1Int64WithTag(out *int64, tag Tag) bool {
	var b CBS
	var negative bool
	if !c.GetASN1(&b, tag) || !b.IsValidASN1Integer(&negative) {
		return false
	}
	if b.Len() > 8 {
		return false
	}
	var signExtend [8]byte
	if negative {
		for i := range signExtend {
			signExtend[i] = 255
		}
	}
	copy(signExtend[8-b.Len():], b.data)
	*out = int64(binary.BigEndian.Uint64(signExtend[:]))
	return true
}

func (c *CBS) GetASN1Bool(out *bool) bool {
	var b CBS
	if !c.GetASN1(&b, Boolean) || b.Len() != 1 {
		return false
	}
	v := b.data[0]
	if v != 0 && v != 255 {
		return false
	}
	*out = v != 0
	return true
}

func (c *CBS) GetOptionalASN1(out *CBS, outPresent *bool, tag Tag) bool {
	present := false
	if c.PeekASN1Tag(tag) {
		if !c.GetASN1(out, tag) {
			return false
		}
		present = true
	}
	if outPresent != nil {
		*outPresent = present
	}
	return true
}

func (c *CBS) GetOptionalASN1OctetString(out *CBS, outPresent *bool, tag Tag) bool {
	var child CBS
	var present bool
	if !c.GetOptionalASN1(&child, &present, tag) {
		return false
	}
	if present {
		if !child.GetASN1(out, OctetString) || child.Len() != 0 {
			return false
		}
	} else {
		out.Init(nil)
	}
	if outPresent != nil {
		*outPresent = present
	}
	return true
}

func (c *CBS) GetOptionalASN1Uint64(out *uint64, tag Tag, def uint64) bool {
	var child CBS
	var present bool
	if !c.GetOptionalASN1(&child, &present, tag) {
		return false
	}
	if present {
		if !child.GetASN1Uint64(out) || child.Len() != 0 {
			return false
		}
	} else {
		*out = def
	}
	return true
}

func (c *CBS) GetOptionalASN1Bool(out *bool, tag Tag, def bool) bool {
	var child, child2 CBS
	var present bool
	if !c.GetOptionalASN1(&child, &present, tag) {
		return false
	}
	if present {
		if !child.GetASN1(&child2, Boolean) || child2.Len() != 1 || child.Len() != 0 {
			return false
		}
		boolean := child2.data[0]
		if boolean == 0 {
			*out = false
		} else if boolean == 0xff {
			*out = true
		} else {
			return false
		}
	} else {
		*out = def
	}
	return true
}

func (c CBS) IsValidASN1BitString() bool {
	var numUnusedBits byte
	if !c.GetU8(&numUnusedBits) || numUnusedBits > 7 {
		return false
	}
	if numUnusedBits == 0 {
		return true
	}
	var last byte
	if !c.GetLastU8(&last) || last&((1<<numUnusedBits)-1) != 0 {
		return false
	}
	return true
}

func (c CBS) ASN1BitStringHasBit(bit uint32) bool {
	if !c.IsValidASN1BitString() {
		return false
	}
	byteNum := int(bit>>3) + 1
	bitNum := 7 - (bit & 7)
	return byteNum < c.Len() && c.data[byteNum]&(1<<bitNum) != 0
}

func (c CBS) IsValidASN1Integer(isNegative *bool) bool {
	var firstByte, secondByte byte
	if !c.GetU8(&firstByte) {
		return false
	}
	if isNegative != nil {
		*isNegative = firstByte&0x80 != 0
	}
	if !c.GetU8(&secondByte) {
		return true
	}
	if (firstByte == 0 && secondByte&0x80 == 0) ||
		(firstByte == 0xff && secondByte&0x80 != 0) {
		return false
	}
	return true
}

func (c CBS) IsUnsignedASN1Integer() bool {
	var isNegative bool
	return c.IsValidASN1Integer(&isNegative) && !isNegative
}

func (c CBS) IsValidASN1OID() bool {
	if c.Len() == 0 {
		return false
	}
	var v, prev byte
	for c.GetU8(&v) {
		if prev&0x80 == 0 && v == 0x80 {
			return false
		}
		prev = v
	}
	return prev&0x80 == 0
}

func (c CBS) ASN1OIDToText() (string, bool) {
	var cbb CBB
	var v uint64
	var txt []byte
	if !cbb.Init(32) {
		goto err
	}
	if !c.GetASN1OIDComponent(&v) {
		goto err
	}
	if v >= 80 {
		if !cbb.AddBytes([]byte("2.")) || !cbb.addDecimalASCII(v-80) {
			goto err
		}
	} else if !cbb.addDecimalASCII(v/40) || !cbb.AddU8('.') || !cbb.addDecimalASCII(v%40) {
		goto err
	}
	for c.Len() != 0 {
		if !c.GetASN1OIDComponent(&v) || !cbb.AddU8('.') || !cbb.addDecimalASCII(v) {
			goto err
		}
	}
	if !cbb.AddU8(0) || !cbb.Finish(&txt) {
		goto err
	}
	return string(txt[:len(txt)-1]), true

err:
	cbb.Cleanup()
	return "", false
}

func (c CBS) IsValidASN1RelativeOID() bool { return c.IsValidASN1OID() }

func (c CBS) ASN1RelativeOIDToText() (string, bool) {
	var b CBB
	if !b.Init(32) {
		return "", false
	}
	defer b.Cleanup()
	if !b.AddASN1RelativeOIDFromDERToText(c.data) {
		return "", false
	}
	var txt []byte
	if !b.AddU8(0) || !b.Finish(&txt) {
		return "", false
	}
	return string(txt[:len(txt)-1]), true
}

func (c *CBS) getTwoDigits(out *int32) bool {
	var firstDigit, secondDigit byte
	if !c.GetU8(&firstDigit) {
		return false
	}
	if !mem.IsDigit(firstDigit) {
		return false
	}
	if !c.GetU8(&secondDigit) {
		return false
	}
	if !mem.IsDigit(secondDigit) {
		return false
	}
	*out = int32(firstDigit-'0')*10 + int32(secondDigit-'0')
	return true
}

func isValidDay(year, month, day int32) bool {
	if day < 1 {
		return false
	}
	switch month {
	case 1, 3, 5, 7, 8, 10, 12:
		return day <= 31
	case 4, 6, 9, 11:
		return day <= 30
	case 2:
		if year%4 == 0 && year%100 != 0 || year%400 == 0 {
			return day <= 29
		} else {
			return day <= 28
		}
	default:
		return false
	}
}

func (c CBS) parseRFC5280TimeInternal(generalized, allowTimezoneOffset bool, out *asn1.TM) bool {
	var year, month, day, hour, min, sec, tmp int32
	var tz byte
	if generalized {
		if !c.getTwoDigits(&tmp) {
			return false
		}
		year = tmp * 100
		if !c.getTwoDigits(&tmp) {
			return false
		}
		year += tmp
	} else {
		year = 1900
		if !c.getTwoDigits(&tmp) {
			return false
		}
		year += tmp
		if year < 1950 {
			year += 100
		}
		if year >= 2050 {
			return false
		}
	}
	if !c.getTwoDigits(&month) || month < 1 || month > 12 ||
		!c.getTwoDigits(&day) || !isValidDay(year, month, day) ||
		!c.getTwoDigits(&hour) || hour > 23 || !c.getTwoDigits(&min) || min > 59 ||
		!c.getTwoDigits(&sec) || sec > 59 || !c.GetU8(&tz) {
		return false
	}
	var offsetSign int32
	switch tz {
	case 'Z':
	case '+':
		offsetSign = -1
	case '-':
		offsetSign = 1
	default:
		return false
	}
	var offsetSeconds int32
	if offsetSign != 0 {
		if !allowTimezoneOffset {
			return false
		}
		var offsetHours, offsetMinutes int32
		if !c.getTwoDigits(&offsetHours) || offsetHours > 23 || !c.getTwoDigits(&offsetMinutes) || offsetMinutes > 59 {
			return false
		}
		offsetSeconds = offsetSign * (offsetHours*3600 + offsetMinutes*60)
	}
	if c.Len() != 0 {
		return false
	}
	if out != nil {
		out.Year = year - 1900
		out.Mon = month - 1
		out.MDay = day
		out.Hour = hour
		out.Min = min
		out.Sec = sec
		if offsetSeconds != 0 && !asn1.GMTimeAdj(out, 0, int64(offsetSeconds)) {
			return false
		}
	}
	return true
}

func (c CBS) ParseGeneralizedTime(out *asn1.TM, allowTimezoneOffset bool) bool {
	return c.parseRFC5280TimeInternal(true, allowTimezoneOffset, out)
}

func (c CBS) ParseUTCTime(out *asn1.TM, allowTimezoneOffset bool) bool {
	return c.parseRFC5280TimeInternal(false, allowTimezoneOffset, out)
}
