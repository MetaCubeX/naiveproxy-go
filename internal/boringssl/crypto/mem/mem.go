// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/mem.cc in NaiveProxy v154.0.8037.49-5.

package mem

func strnlen(s []byte) int {
	for i, c := range s {
		if c == 0 {
			return i
		}
	}
	return len(s)
}

func IsAlpha(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func IsDigit(c byte) bool { return c >= '0' && c <= '9' }

func IsXDigit(c byte) bool {
	return IsDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func IsAlnum(c byte) bool { return IsAlpha(c) || IsDigit(c) }

func ToLower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

// Strndup copies up to the first NUL. A Go string records its own length.
func Strndup(s []byte) string {
	n := strnlen(s)
	return string(s[:n])
}

func Memdup(data []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	ret := make([]byte, len(data))
	copy(ret, data)
	return ret
}
