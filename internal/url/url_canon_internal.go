// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/url_canon_internal.{h,cc} in NaiveProxy v154.0.8037.49-5.

package url

import (
	"github.com/metacubex/naiveproxy-go/internal/base"
)

const minimumLengthForSIMD = 50

type sharedCharTypes byte

const (
	charQuery sharedCharTypes = 1 << iota
	charUserInfo
	charIPv4
	charHex
	charDec
	charOct
	charComponent
)

// kSharedCharTypeTable. Bytes 0x80..0xff have no flags.
var sharedCharTypeTable = [256]sharedCharTypes{
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x00 - 0x0f
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x10 - 0x1f
	0,                                        // 0x20  ' ' (escape spaces in queries)
	charQuery | charUserInfo | charComponent, // 0x21  !
	0,                                        // 0x22  "
	0,                                        // 0x23  #  (invalid in query since it marks the ref)
	charQuery | charUserInfo,                 // 0x24  $
	charQuery | charUserInfo,                 // 0x25  %
	charQuery | charUserInfo,                 // 0x26  &
	0,                                        // 0x27  '  (Try to prevent XSS.)
	charQuery | charUserInfo | charComponent, // 0x28  (
	charQuery | charUserInfo | charComponent, // 0x29  )
	charQuery | charUserInfo | charComponent, // 0x2a  *
	charQuery | charUserInfo,                 // 0x2b  +
	charQuery | charUserInfo,                 // 0x2c  ,
	charQuery | charUserInfo | charComponent, // 0x2d  -
	charQuery | charUserInfo | charIPv4 | charComponent, // 0x2e  .
	charQuery, // 0x2f  /
	charQuery | charUserInfo | charIPv4 | charHex | charDec | charOct | charComponent, // 0x30  0
	charQuery | charUserInfo | charIPv4 | charHex | charDec | charOct | charComponent, // 0x31  1
	charQuery | charUserInfo | charIPv4 | charHex | charDec | charOct | charComponent, // 0x32  2
	charQuery | charUserInfo | charIPv4 | charHex | charDec | charOct | charComponent, // 0x33  3
	charQuery | charUserInfo | charIPv4 | charHex | charDec | charOct | charComponent, // 0x34  4
	charQuery | charUserInfo | charIPv4 | charHex | charDec | charOct | charComponent, // 0x35  5
	charQuery | charUserInfo | charIPv4 | charHex | charDec | charOct | charComponent, // 0x36  6
	charQuery | charUserInfo | charIPv4 | charHex | charDec | charOct | charComponent, // 0x37  7
	charQuery | charUserInfo | charIPv4 | charHex | charDec | charComponent,           // 0x38  8
	charQuery | charUserInfo | charIPv4 | charHex | charDec | charComponent,           // 0x39  9
	charQuery, // 0x3a  :
	charQuery, // 0x3b  ;
	0,         // 0x3c  <  (Try to prevent certain types of XSS.)
	charQuery, // 0x3d  =
	0,         // 0x3e  >  (Try to prevent certain types of XSS.)
	charQuery, // 0x3f  ?
	charQuery, // 0x40  @
	charQuery | charUserInfo | charIPv4 | charHex | charComponent, // 0x41  A
	charQuery | charUserInfo | charIPv4 | charHex | charComponent, // 0x42  B
	charQuery | charUserInfo | charIPv4 | charHex | charComponent, // 0x43  C
	charQuery | charUserInfo | charIPv4 | charHex | charComponent, // 0x44  D
	charQuery | charUserInfo | charIPv4 | charHex | charComponent, // 0x45  E
	charQuery | charUserInfo | charIPv4 | charHex | charComponent, // 0x46  F
	charQuery | charUserInfo | charComponent,                      // 0x47  G
	charQuery | charUserInfo | charComponent,                      // 0x48  H
	charQuery | charUserInfo | charComponent,                      // 0x49  I
	charQuery | charUserInfo | charComponent,                      // 0x4a  J
	charQuery | charUserInfo | charComponent,                      // 0x4b  K
	charQuery | charUserInfo | charComponent,                      // 0x4c  L
	charQuery | charUserInfo | charComponent,                      // 0x4d  M
	charQuery | charUserInfo | charComponent,                      // 0x4e  N
	charQuery | charUserInfo | charComponent,                      // 0x4f  O
	charQuery | charUserInfo | charComponent,                      // 0x50  P
	charQuery | charUserInfo | charComponent,                      // 0x51  Q
	charQuery | charUserInfo | charComponent,                      // 0x52  R
	charQuery | charUserInfo | charComponent,                      // 0x53  S
	charQuery | charUserInfo | charComponent,                      // 0x54  T
	charQuery | charUserInfo | charComponent,                      // 0x55  U
	charQuery | charUserInfo | charComponent,                      // 0x56  V
	charQuery | charUserInfo | charComponent,                      // 0x57  W
	charQuery | charUserInfo | charIPv4 | charComponent,           // 0x58  X
	charQuery | charUserInfo | charComponent,                      // 0x59  Y
	charQuery | charUserInfo | charComponent,                      // 0x5a  Z
	charQuery,                                                     // 0x5b  [
	charQuery,                                                     // 0x5c  '\'
	charQuery,                                                     // 0x5d  ]
	charQuery,                                                     // 0x5e  ^
	charQuery | charUserInfo | charComponent,                      // 0x5f  _
	charQuery,                                                     // 0x60  `
	charQuery | charUserInfo | charIPv4 | charHex | charComponent, // 0x61  a
	charQuery | charUserInfo | charIPv4 | charHex | charComponent, // 0x62  b
	charQuery | charUserInfo | charIPv4 | charHex | charComponent, // 0x63  c
	charQuery | charUserInfo | charIPv4 | charHex | charComponent, // 0x64  d
	charQuery | charUserInfo | charIPv4 | charHex | charComponent, // 0x65  e
	charQuery | charUserInfo | charIPv4 | charHex | charComponent, // 0x66  f
	charQuery | charUserInfo | charComponent,                      // 0x67  g
	charQuery | charUserInfo | charComponent,                      // 0x68  h
	charQuery | charUserInfo | charComponent,                      // 0x69  i
	charQuery | charUserInfo | charComponent,                      // 0x6a  j
	charQuery | charUserInfo | charComponent,                      // 0x6b  k
	charQuery | charUserInfo | charComponent,                      // 0x6c  l
	charQuery | charUserInfo | charComponent,                      // 0x6d  m
	charQuery | charUserInfo | charComponent,                      // 0x6e  n
	charQuery | charUserInfo | charComponent,                      // 0x6f  o
	charQuery | charUserInfo | charComponent,                      // 0x70  p
	charQuery | charUserInfo | charComponent,                      // 0x71  q
	charQuery | charUserInfo | charComponent,                      // 0x72  r
	charQuery | charUserInfo | charComponent,                      // 0x73  s
	charQuery | charUserInfo | charComponent,                      // 0x74  t
	charQuery | charUserInfo | charComponent,                      // 0x75  u
	charQuery | charUserInfo | charComponent,                      // 0x76  v
	charQuery | charUserInfo | charComponent,                      // 0x77  w
	charQuery | charUserInfo | charIPv4 | charComponent,           // 0x78  x
	charQuery | charUserInfo | charComponent,                      // 0x79  y
	charQuery | charUserInfo | charComponent,                      // 0x7a  z
	charQuery,                                                     // 0x7b  {
	charQuery,                                                     // 0x7c  |
	charQuery,                                                     // 0x7d  }
	charQuery | charUserInfo | charComponent,                      // 0x7e  ~
	0,                                                             // 0x7f
}

func isCharOfType(c byte, kind sharedCharTypes) bool {
	return sharedCharTypeTable[c]&kind != 0
}

func isIPv4Char(c byte) bool { return isCharOfType(c, charIPv4) }
func isHexChar(c byte) bool  { return isCharOfType(c, charHex) }

var charToHexLookup = [8]byte{0, '0', 'A' - 10, 'a' - 10}

func hexCharToValue(c byte) byte { return c - charToHexLookup[c/0x20] }

func isDot(s string) int {
	if len(s) > 0 && s[0] == '.' {
		return 1
	}
	if len(s) >= 3 && s[:2] == "%2" && (s[2] == 'e' || s[2] == 'E') {
		return 3
	}
	return 0
}

func AppendEscapedChar[C byte | uint16](output []C, ch byte) []C {
	output = append(output, '%')
	var buf [2]byte
	hex := base.AppendHexEncodedByte(ch, buf[:0], true)
	return append(output, C(hex[0]), C(hex[1]))
}

// DoAppendUtf8 instantiated with AppendEscapedChar.
func appendUTF8EscapedValue(output []byte, charValue rune) []byte {
	if charValue <= 0x7f {
		output = AppendEscapedChar(output, byte(charValue))
	} else if charValue <= 0x7ff {
		output = AppendEscapedChar(output, 0xc0|byte(charValue>>6))
		output = AppendEscapedChar(output, 0x80|byte(charValue&0x3f))
	} else if charValue <= 0xffff {
		output = AppendEscapedChar(output, 0xe0|byte(charValue>>12))
		output = AppendEscapedChar(output, 0x80|byte((charValue>>6)&0x3f))
		output = AppendEscapedChar(output, 0x80|byte(charValue&0x3f))
	} else {
		output = AppendEscapedChar(output, 0xf0|byte(charValue>>18))
		output = AppendEscapedChar(output, 0x80|byte((charValue>>12)&0x3f))
		output = AppendEscapedChar(output, 0x80|byte((charValue>>6)&0x3f))
		output = AppendEscapedChar(output, 0x80|byte(charValue&0x3f))
	}
	return output
}

const unicodeReplacementCharacter = 0xfffd

func appendUTF16Value(codePoint rune, output *[]uint16) {
	if codePoint > 0xffff {
		*output = append(*output, uint16((codePoint>>10)+0xd7c0))
		*output = append(*output, uint16((codePoint&0x3ff)|0xdc00))
	} else {
		*output = append(*output, uint16(codePoint))
	}
}

func appendUTF8EscapedChar[S string | []uint16](output []byte, str S, begin *int) []byte {
	var ch rune
	switch s := any(str).(type) {
	case string:
		ch, _ = readUTFCharLossy(s, begin)
	case []uint16:
		ch, _ = readUTFCharLossyW(s, begin)
	}
	return appendUTF8EscapedValue(output, ch)
}

func isInC0ControlPercentEncodeSet(ch byte) bool {
	return ch < 0x20 || ch > 0x7e
}

// Go cannot index the union of an 8-bit string and a UTF-16 slice.
func codeUnitAt(narrow string, wide []uint16, i int) uint16 {
	if wide != nil {
		return wide[i]
	}
	return uint16(narrow[i])
}

func decodeEscaped[S string | []uint16](spec S, begin *int) (byte, bool) {
	if *begin+3 > len(spec) {
		return 0, false
	}
	narrow, _ := any(spec).(string)
	wide, _ := any(spec).([]uint16)
	a, b := codeUnitAt(narrow, wide, *begin+1), codeUnitAt(narrow, wide, *begin+2)
	if a > 255 || b > 255 {
		return 0, false
	}
	first := byte(a)
	second := byte(b)
	if !isHexChar(first) || !isHexChar(second) {
		return 0, false
	}
	unescapedValue := (hexCharToValue(first) << 4) + hexCharToValue(second)
	*begin += 2
	return unescapedValue, true
}

func stringToUint64WithBase(str string, base int) uint64 {
	var result uint64
	for i := 0; i < len(str); i++ {
		digit := str[i]
		value := -1
		if digit >= '0' && digit <= '9' {
			value = int(digit - '0')
		} else if digit >= 'A' && digit <= 'Z' {
			value = int(digit-'A') + 10
		} else if digit >= 'a' && digit <= 'z' {
			value = int(digit-'a') + 10
		}
		if value < 0 || value >= base {
			break
		}
		result = result*uint64(base) + uint64(value)
	}
	return result
}

// Scan the same whole blocks as the SSE2 and NEON paths.
func findInitialQuerySafeString(source string) int {
	const chunkSize = 16
	i := 0
	for ; i+chunkSize <= len(source); i += chunkSize {
		for j := i; j < i+chunkSize; j++ {
			b := source[j]
			if !(b >= 0x24 && b <= 0x7e && b != 0x27 && b != 0x3c && b != 0x3e) {
				return i
			}
		}
	}
	return i
}

func doAppendStringOfType(source string, kind sharedCharTypes, output *CanonOutput) {
	i := 0
	length := len(source)
	if kind == charQuery && length >= minimumLengthForSIMD {
		i = findInitialQuerySafeString(source)
		output.append(source[:i])
	}
	for ; i < length; i++ {
		if source[i] >= 0x80 {
			codePoint, _ := readUTFCharLossy(source, &i)
			*output = appendUTF8EscapedValue(*output, codePoint)
		} else {
			uch := source[i]
			if !isCharOfType(uch, kind) {
				*output = AppendEscapedChar(*output, uch)
			} else {
				output.pushBack(uch)
			}
		}
	}
}

func doAppendInvalidNarrowString[S string | []uint16](input S, output *CanonOutput) {
	end := len(input)
	narrow, _ := any(input).(string)
	wide, _ := any(input).([]uint16)
	for i := 0; i < end; i++ {
		uch := codeUnitAt(narrow, wide, i)
		if uch >= 0x80 {
			*output = appendUTF8EscapedChar(*output, input, &i)
		} else if uch <= ' ' || uch == 0x7f {
			*output = AppendEscapedChar(*output, byte(uch))
		} else {
			output.pushBack(byte(uch))
		}
	}
}

func doOverrideComponent(overrideSource *string, overrideComponent Component, dest **string, destComponent *Component) {
	if overrideSource != nil {
		*dest = overrideSource
		*destComponent = overrideComponent
	}
}

func setupOverrideComponents(repl, overridden *Replacements) {
	replSource := &repl.sources
	replParsed := &repl.components
	source := &overridden.sources
	parsed := &overridden.components
	doOverrideComponent(replSource.scheme, replParsed.scheme, &source.scheme, &parsed.scheme)
	doOverrideComponent(replSource.username, replParsed.username, &source.username, &parsed.username)
	doOverrideComponent(replSource.password, replParsed.password, &source.password, &parsed.password)
	doOverrideComponent(replSource.host, replParsed.host, &source.host, &parsed.host)
	doOverrideComponent(replSource.port, replParsed.port, &source.port, &parsed.port)
	doOverrideComponent(replSource.path, replParsed.path, &source.path, &parsed.path)
	doOverrideComponent(replSource.query, replParsed.query, &source.query, &parsed.query)
	doOverrideComponent(replSource.ref, replParsed.ref, &source.ref, &parsed.ref)
}

func readUTFCharLossy(str string, begin *int) (rune, bool) {
	codePoint, ok := base.ReadUnicodeCharacter(str, begin)
	if !ok {
		return unicodeReplacementCharacter, false
	}
	return codePoint, true
}

func readUTFCharLossyW(str []uint16, begin *int) (rune, bool) {
	codePoint, ok := base.ReadUnicodeCharacterW(str, begin)
	if !ok {
		return unicodeReplacementCharacter, false
	}
	return codePoint, true
}

func appendInvalidNarrowString(input string, output *CanonOutput) {
	doAppendInvalidNarrowString(input, output)
}

func appendInvalidNarrowStringW(input []uint16, output *CanonOutput) {
	doAppendInvalidNarrowString(input, output)
}

func convertUTF8ToUTF16(input string, output *[]uint16) bool {
	success := true
	for i := 0; i < len(input); i++ {
		codePoint, valid := readUTFCharLossy(input, &i)
		success = success && valid
		appendUTF16Value(codePoint, output)
	}
	return success
}
