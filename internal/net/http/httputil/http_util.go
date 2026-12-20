// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_util.{h,cc} in NaiveProxy v154.0.8037.49-5.

// Package httputil shares Chromium's HTTP field and whitespace rules
// across the header parser, SPDY coalescer and proxy URI parser.
package httputil

func IsValidHeaderName(name string) bool { return IsToken(name) }

func IsValidHeaderValue(value string) bool {
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == 0 || c == '\r' || c == '\n' {
			return false
		}
	}
	return true
}

func IsLWS(c byte) bool { return c == ' ' || c == '\t' }

func TrimLWS(s string) string {
	begin, end := TrimLWSOffsets(s, 0, len(s))
	return s[begin:end]
}

func TrimLWSOffsets(s string, beginOffset, endOffset int) (int, int) {
	for beginOffset < endOffset && IsLWS(s[beginOffset]) {
		beginOffset++
	}
	for beginOffset < endOffset && IsLWS(s[endOffset-1]) {
		endOffset--
	}
	return beginOffset, endOffset
}

var isTokenCharMask = func() [8]uint32 {
	var mask [8]uint32
	for i := 0; i < 256; i++ {
		if !(i >= 0x7f || i <= 0x20 || i == '(' || i == ')' || i == '<' ||
			i == '>' || i == '@' || i == ',' || i == ';' || i == ':' ||
			i == '\\' || i == '"' || i == '/' || i == '[' || i == ']' ||
			i == '?' || i == '=' || i == '{' || i == '}') {
			mask[i>>5] |= uint32(1) << (i & 31)
		}
	}
	return mask
}()

func IsTokenChar(c byte) bool {
	return (isTokenCharMask[c>>5]>>(c&31))&1 != 0
}

func IsToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !IsTokenChar(s[i]) {
			return false
		}
	}
	return true
}
