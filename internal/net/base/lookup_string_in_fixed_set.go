// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/lookup_string_in_fixed_set.cc in NaiveProxy v154.0.8037.49-5.

package base

const (
	ruleException = 1 << iota
	ruleWildcard
	rulePrivate
)

func getNextOffset(bytes, offsetBytes *[]byte) bool {
	if len(*bytes) == 0 {
		return false
	}
	v := *bytes
	var offset, bytesConsumed int
	switch v[0] & 0x60 {
	case 0x60:
		offset = int(v[0]&0x1f)<<16 | int(v[1])<<8 | int(v[2])
		bytesConsumed = 3
	case 0x40:
		offset = int(v[0]&0x1f)<<8 | int(v[1])
		bytesConsumed = 2
	default:
		offset = int(v[0] & 0x3f)
		bytesConsumed = 1
	}
	*offsetBytes = (*offsetBytes)[offset:]
	if v[0]&0x80 != 0 {
		*bytes = nil
	} else {
		*bytes = v[bytesConsumed:]
	}
	return true
}

func isEOL(v byte) bool        { return v&0x80 != 0 }
func isMatch(v, key byte) bool { return v&0x7f == key }
func getReturnValue(v byte) (byte, bool) {
	if v&0xe0 == 0x80 {
		return v & 0x1f, true
	}
	return 0, false
}

type fixedSetIncrementalLookup struct {
	bytes                         []byte
	bytesStartsWithLabelCharacter bool
}

func (l *fixedSetIncrementalLookup) advance(input byte) bool {
	if len(l.bytes) == 0 {
		return false
	}
	if input >= 0x20 {
		if l.bytesStartsWithLabelCharacter {
			isLastCharInLabel := isEOL(l.bytes[0])
			if isMatch(l.bytes[0], input) {
				l.bytes = l.bytes[1:]
				l.bytesStartsWithLabelCharacter = !isLastCharInLabel
				return true
			}
		} else {
			offsetBytes := l.bytes
			for getNextOffset(&l.bytes, &offsetBytes) {
				isLastCharInLabel := isEOL(offsetBytes[0])
				if isMatch(offsetBytes[0], input) {
					l.bytes = offsetBytes[1:]
					l.bytesStartsWithLabelCharacter = !isLastCharInLabel
					return true
				}
			}
		}
	}
	l.bytes = nil
	l.bytesStartsWithLabelCharacter = false
	return false
}

func (l fixedSetIncrementalLookup) getResultForCurrentSequence() (byte, bool) {
	if l.bytesStartsWithLabelCharacter {
		return getReturnValue(l.bytes[0])
	}
	tempBytes, offsetBytes := l.bytes, l.bytes
	for getNextOffset(&tempBytes, &offsetBytes) {
		if ret, ok := getReturnValue(offsetBytes[0]); ok {
			return ret, true
		}
	}
	return 0, false
}

func lookupStringInFixedSet(graph []byte, key string) (byte, bool) {
	lookup := fixedSetIncrementalLookup{bytes: graph}
	for i := 0; i < len(key); i++ {
		if !lookup.advance(key[i]) {
			return 0, false
		}
	}
	return lookup.getResultForCurrentSequence()
}

type suffixMatch struct {
	tags   byte
	suffix string
}

func lookupSuffixInReversedSet(graph []byte, includePrivate bool, host string) (suffixMatch, bool) {
	lookup := fixedSetIncrementalLookup{bytes: graph}
	var result suffixMatch
	for pos := len(host) - 1; pos >= 0 && lookup.advance(host[pos]); pos-- {
		if pos == 0 || host[pos-1] == '.' {
			if v, ok := lookup.getResultForCurrentSequence(); ok {
				if v&rulePrivate != 0 && !includePrivate {
					break
				}
				result = suffixMatch{v, host[pos:]}
			}
		}
	}
	return result, result.suffix != ""
}
