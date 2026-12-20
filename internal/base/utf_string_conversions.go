// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/strings/utf_string_conversions.cc in NaiveProxy v154.0.8037.49-5.

package base

const errorCodePoint = 0xfffd

func doUTFConversion8(src string, dest []uint16) ([]uint16, bool) {
	success := true
	for i := 0; i < len(src); {
		var codePoint rune
		codePoint, i = cbu8Next(src, i)
		if !isValidCodepoint(codePoint) {
			success = false
			codePoint = errorCodePoint
		}
		dest = cbu16AppendUnsafe(dest, codePoint)
	}
	return dest, success
}

func doUTFConversion16(src []uint16, dest []byte) ([]byte, bool) {
	success := true
	convertSingleChar := func(in uint16) rune {
		if !cbu16IsSingle(in) || !isValidCodepoint(rune(in)) {
			success = false
			return errorCodePoint
		}
		return rune(in)
	}
	i := 0
	for i+1 < len(src) {
		var codePoint rune
		if cbu16IsLead(src[i]) && cbu16IsTrail(src[i+1]) {
			codePoint = cbu16GetSupplementary(src[i], src[i+1])
			if !isValidCodepoint(codePoint) {
				codePoint = errorCodePoint
				success = false
			}
			i += 2
		} else {
			codePoint = convertSingleChar(src[i])
			i++
		}
		dest = cbu8AppendUnsafe(dest, codePoint)
	}
	if i < len(src) {
		dest = cbu8AppendUnsafe(dest, convertSingleChar(src[i]))
	}
	return dest, success
}

// kUtfConversionAsciiFastPath is disabled in the pinned build. The default
// path first checks the entire input for ASCII.
func utfConversion[Src string | []uint16, Dest byte | uint16](src Src, dest *[]Dest, sizeCoefficient int, convert func(Src, []Dest) ([]Dest, bool)) bool {
	if isStringASCII(src) {
		out := *dest
		if cap(out) < len(src) {
			out = make([]Dest, len(src))
		} else {
			out = out[:len(src)]
		}
		switch s := any(src).(type) {
		case string:
			for i := 0; i < len(s); i++ {
				out[i] = Dest(s[i])
			}
		case []uint16:
			for i, c := range s {
				out[i] = Dest(c)
			}
		}
		*dest = out
		return true
	}
	maxDestLen := len(src) * sizeCoefficient
	out := (*dest)[:0]
	if cap(out) < maxDestLen {
		out = make([]Dest, 0, maxDestLen)
	}
	var ok bool
	*dest, ok = convert(src, out)
	return ok
}

func UTF8ToUTF16Into(src string, output *[]uint16) bool {
	return utfConversion(src, output, 1, doUTFConversion8)
}

func UTF8ToUTF16(utf8 string) []uint16 {
	var ret []uint16
	UTF8ToUTF16Into(utf8, &ret)
	return ret
}

func utf16ToUTF8(src []uint16, output *[]byte) bool {
	return utfConversion(src, output, 3, doUTFConversion16)
}

func UTF16ToUTF8(utf16 []uint16) string {
	var ret []byte
	utf16ToUTF8(utf16, &ret)
	return string(ret)
}
