// Copyright 2017 The Abseil Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// Go translation of the Base64 routines used by StructuredHeaderParser in
// src/third_party/abseil-cpp/absl/strings/escaping.cc, NaiveProxy v154.0.8037.49-5.
// Abseil revision 1c84143fb79e6041f3e0596df51c3ae7d7e46a8a.

package common

import "math"

func base64EscapeInternal(src string, dest []byte, base64 string, doPadding bool) int {
	const pad64 = '='
	if len(src) > (math.MaxInt-1)/4*3 || uint64(len(src))*4 > uint64(len(dest))*3 {
		return 0
	}
	curDest, curSrc := dest, src
	for len(curSrc) > 3 {
		// big_endian::Load32(cur_src) >> 8, without copying a string to []byte.
		in := uint32(curSrc[0])<<16 | uint32(curSrc[1])<<8 | uint32(curSrc[2])
		curDest[0] = base64[in>>18]
		in &= 0x3ffff
		curDest[1] = base64[in>>12]
		in &= 0xfff
		curDest[2] = base64[in>>6]
		in &= 0x3f
		curDest[3] = base64[in]
		curDest = curDest[4:]
		curSrc = curSrc[3:]
	}

	switch len(curSrc) {
	case 0:
	case 1:
		if len(curDest) < 2 {
			return 0
		}
		in := uint32(curSrc[0])
		curDest[0] = base64[in>>2]
		in &= 0x3
		curDest[1] = base64[in<<4]
		curDest = curDest[2:]
		if doPadding {
			if len(curDest) < 2 {
				return 0
			}
			curDest[0], curDest[1] = pad64, pad64
			curDest = curDest[2:]
		}
	case 2:
		if len(curDest) < 3 {
			return 0
		}
		in := uint32(curSrc[0])<<8 | uint32(curSrc[1])
		curDest[0] = base64[in>>10]
		in &= 0x3ff
		curDest[1] = base64[in>>4]
		in &= 0xf
		curDest[2] = base64[in<<2]
		curDest = curDest[3:]
		if doPadding {
			if len(curDest) < 1 {
				return 0
			}
			curDest[0] = pad64
			curDest = curDest[1:]
		}
	case 3:
		if len(curDest) < 4 {
			return 0
		}
		in := uint32(curSrc[0])<<16 | uint32(curSrc[1])<<8 | uint32(curSrc[2])
		curDest[0] = base64[in>>18]
		in &= 0x3ffff
		curDest[1] = base64[in>>12]
		in &= 0xfff
		curDest[2] = base64[in>>6]
		in &= 0x3f
		curDest[3] = base64[in]
		curDest = curDest[4:]
	}
	return len(dest) - len(curDest)
}

// strings_internal::CalculateBase64EscapedLenInternal in
// third_party/abseil-cpp/absl/strings/internal/escaping.cc.
// Go slice lengths use signed int. Reject sizes that cannot fit.
func calculateBase64EscapedLenInternal(inputLen int, doPadding bool) int {
	const maxSize = (math.MaxInt - 1) / 4 * 3
	if inputLen > maxSize {
		return -1
	}
	length := inputLen / 3 * 4
	if inputLen%3 == 0 {
		return length
	} else if inputLen%3 == 1 {
		length += 2
		if doPadding {
			length += 2
		}
	} else {
		length += 3
		if doPadding {
			length++
		}
	}
	return length
}

func base64EscapeToStringInternal(src string, doPadding bool, base64Chars string) string {
	calcEscapedSize := calculateBase64EscapedLenInternal(len(src), doPadding)
	if calcEscapedSize < 0 {
		return ""
	}
	escaped := make([]byte, calcEscapedSize)
	escapedLen := base64EscapeInternal(src, escaped, base64Chars, doPadding)
	return string(escaped[:escapedLen])
}

// Base64UnescapeInternal, for the overload with a destination buffer.
// The bulk loop handles complete groups. On the first non-alphabet byte,
// GET_INPUT retains the partial group's state for the tail loop.
func base64UnescapeInternal(src string, dest []byte, unbase64 *[256]int8) (int, bool) {
	const pad64Equals, pad64Dot = '=', '.'
	destIdx := 0
	var decode int8
	state := 0
	var ch byte
	var temp uint32
	pos := 0

bulk:
	for len(src)-pos >= 4 {
		slow := src[pos] == 0 || src[pos+1] == 0 || src[pos+2] == 0
		if !slow {
			temp = uint32(unbase64[src[pos]])<<18 |
				uint32(unbase64[src[pos+1]])<<12 |
				uint32(unbase64[src[pos+2]])<<6 |
				uint32(unbase64[src[pos+3]])
			slow = temp&0x80000000 != 0
		}
		if slow {
			temp = 0
			for remain := 4; remain > 0; {
				ch = src[pos]
				pos++
				decode = unbase64[ch]
				if decode < 0 {
					if asciiIsSpace(ch) && len(src)-pos >= remain {
						continue
					}
					state = 4 - remain
					break bulk
				}
				temp = temp<<6 | uint32(decode)
				remain--
			}
		} else {
			pos += 4
		}
		if destIdx+3 > len(dest) {
			return 0, false
		}
		dest[destIdx+2] = byte(temp)
		temp >>= 8
		dest[destIdx+1] = byte(temp)
		temp >>= 8
		dest[destIdx] = byte(temp)
		destIdx += 3
	}

	if decode < 0 && ch != pad64Equals && ch != pad64Dot && !asciiIsSpace(ch) {
		return 0, false
	}
	if ch == pad64Equals || ch == pad64Dot {
		pos--
	} else {
		for pos < len(src) {
			ch = src[pos]
			pos++
			decode = unbase64[ch]
			if decode < 0 {
				if asciiIsSpace(ch) {
					continue
				} else if ch == pad64Equals || ch == pad64Dot {
					pos--
					break
				}
				return 0, false
			}
			temp = temp<<6 | uint32(decode)
			state++
			if state == 4 {
				if destIdx+3 > len(dest) {
					return 0, false
				}
				dest[destIdx+2] = byte(temp)
				temp >>= 8
				dest[destIdx+1] = byte(temp)
				temp >>= 8
				dest[destIdx] = byte(temp)
				destIdx += 3
				state = 0
				temp = 0
			}
		}
	}

	expectedEquals := 0
	switch state {
	case 0:
	case 1:
		return 0, false
	case 2:
		if destIdx+1 > len(dest) {
			return 0, false
		}
		temp >>= 4
		dest[destIdx] = byte(temp)
		destIdx++
		expectedEquals = 2
	case 3:
		if destIdx+2 > len(dest) {
			return 0, false
		}
		temp >>= 2
		dest[destIdx+1] = byte(temp)
		temp >>= 8
		dest[destIdx] = byte(temp)
		destIdx += 2
		expectedEquals = 1
	}

	equals := 0
	for pos < len(src) {
		if src[pos] == pad64Equals || src[pos] == pad64Dot {
			equals++
		} else if !asciiIsSpace(src[pos]) {
			return 0, false
		}
		pos++
	}
	ok := equals == 0 || equals == expectedEquals
	if ok {
		return destIdx, true
	}
	return 0, false
}

func base64UnescapeToStringInternal(src string, unbase64 *[256]int8) (ByteSequence, bool) {
	destLen := 3*(len(src)/4) + len(src)%4
	dest := make([]byte, destLen)
	length, ok := base64UnescapeInternal(src, dest, unbase64)
	if !ok {
		length = 0
	}
	return ByteSequence(dest[:length]), ok
}

func base64Unescape(src string) (ByteSequence, bool) {
	return base64UnescapeToStringInternal(src, &unBase64)
}

func base64Escape(src ByteSequence) string {
	return base64EscapeToStringInternal(string(src), true, base64Alphabet)
}
