// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/strings/utf_string_conversion_utils.{h,cc} in NaiveProxy v154.0.8037.49-5.

package base

func isValidCodepoint(codePoint rune) bool {
	return (codePoint >= 0 && codePoint < 0xd800) || (codePoint >= 0xe000 && codePoint <= 0x10ffff)
}

func ReadUnicodeCharacter(src string, charIndex *int) (rune, bool) {
	if *charIndex >= len(src) {
		return 0, false
	}
	codePoint, next := cbu8Next(src, *charIndex)
	*charIndex = next - 1
	return codePoint, isValidCodepoint(codePoint)
}

func ReadUnicodeCharacterW(src []uint16, charIndex *int) (rune, bool) {
	if *charIndex >= len(src) {
		return 0, false
	}
	var codePoint rune
	if cbu16IsSurrogate(src[*charIndex]) {
		if !cbu16IsSurrogateLead(src[*charIndex]) || *charIndex >= len(src)-1 || !cbu16IsTrail(src[*charIndex+1]) {
			return 0, false
		}
		codePoint = cbu16GetSupplementary(src[*charIndex], src[*charIndex+1])
		(*charIndex)++
	} else {
		codePoint = rune(src[*charIndex])
	}
	return codePoint, isValidCodepoint(codePoint)
}
