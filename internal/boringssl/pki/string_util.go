// Copyright 2022 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/string_util.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/base64"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/mem"
)

func IsASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] > 127 {
			return false
		}
	}
	return true
}

func IsEqualNoCase(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if mem.ToLower(a[i]) != mem.ToLower(b[i]) {
			return false
		}
	}
	return true
}

func EndsWithNoCase(s, suffix string) bool {
	return len(suffix) <= len(s) && IsEqualNoCase(suffix, s[len(s)-len(suffix):])
}

func StartsWithNoCase(s, prefix string) bool {
	return len(prefix) <= len(s) && IsEqualNoCase(prefix, s[:len(prefix)])
}

func FindAndReplace(s, find, replace string) string {
	var ret strings.Builder
	if find == "" {
		return s
	}
	for s != "" {
		i := strings.Index(s, find)
		if i < 0 {
			ret.WriteString(s)
			break
		}
		ret.WriteString(s[:i])
		ret.WriteString(replace)
		s = s[i+len(find):]
	}
	return ret.String()
}

func EndsWith(s, suffix string) bool {
	return len(suffix) <= len(s) && suffix == s[len(s)-len(suffix):]
}

func StartsWith(s, prefix string) bool { return len(prefix) <= len(s) && prefix == s[:len(prefix)] }

func HexEncode(data []byte) string {
	var ret strings.Builder
	ret.Grow(len(data) * 2)
	for _, b := range data {
		const hex = "0123456789ABCDEF"
		ret.WriteByte(hex[b>>4])
		ret.WriteByte(hex[b&15])
	}
	return ret.String()
}

func SplitString(s string, split byte) []string {
	var out []string
	if s == "" {
		return out
	}
	for {
		i := strings.IndexByte(s, split)
		if i < 0 {
			out = append(out, s)
			break
		}
		out = append(out, s[:i])
		s = s[i+1:]
	}
	return out
}

func Base64Encode(input string, output *string) bool {
	var n int
	if !base64.EncodedLength(&n, len(input)) {
		return false
	}
	encoded := make([]byte, n)
	n = base64.EncodeBlock(encoded, []byte(input))
	if n == 0 {
		return false
	}
	*output = string(encoded[:n])
	return true
}

func Base64Decode(input string, output *string) bool {
	var n int
	if !base64.DecodedLength(&n, len(input)) {
		return false
	}
	decoded := make([]byte, n)
	if !base64.DecodeBase64(decoded, &n, []byte(input)) {
		return false
	}
	*output = string(decoded[:n])
	return true
}
