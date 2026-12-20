// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/lookup_string_in_fixed_set.cc in NaiveProxy v154.0.8037.49-5.

package base

const (
	ruleException = 1 << iota
	ruleWildcard
	rulePrivate
)

func getNextOffset(b, offset *[]byte) bool {
	if len(*b) == 0 {
		return false
	}
	v := *b
	n, step := 0, 0
	switch v[0] & 0x60 {
	case 0x60:
		n = int(v[0]&31)<<16 | int(v[1])<<8 | int(v[2])
		step = 3
	case 0x40:
		n = int(v[0]&31)<<8 | int(v[1])
		step = 2
	default:
		n = int(v[0] & 63)
		step = 1
	}
	*offset = (*offset)[n:]
	if v[0]&0x80 != 0 {
		*b = nil
	} else {
		*b = v[step:]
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
	if input >= 0x20 && input < 0x80 {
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
