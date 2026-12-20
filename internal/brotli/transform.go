// Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.
// MIT license. See licenses/brotli.txt.
// Go translation of third_party/brotli/common/transform.{c,h} in NaiveProxy v154.0.8037.49-5.

package brotli

const (
	transformOmitLast9      = 9
	transformUppercaseFirst = 10
	transformUppercaseAll   = 11
	transformOmitFirst1     = 12
	transformOmitFirst9     = 20
)

type transforms struct {
	prefixSuffix     []byte
	prefixSuffixMap  []uint16
	numTransforms    int
	transforms       []byte
	cutOffTransforms [transformOmitLast9 + 1]int16
}

var kBrotliTransforms = transforms{
	prefixSuffix:     prefixSuffix[:],
	prefixSuffixMap:  prefixSuffixMap[:],
	numTransforms:    len(transformsData) / 3,
	transforms:       transformsData[:],
	cutOffTransforms: [transformOmitLast9 + 1]int16{0, 12, 27, 23, 42, 63, 56, 48, 59, 64},
}

func toUpperCase(p []byte) int {
	if p[0] < 0xc0 {
		if p[0] >= 'a' && p[0] <= 'z' {
			p[0] ^= 32
		}
		return 1
	}
	if p[0] < 0xe0 {
		p[1] ^= 32
		return 2
	}
	p[2] ^= 5
	return 3
}

// The built-in dictionary contains only the identity, omit and uppercase
// transforms. The optional shared-dictionary extension is not negotiated.
func transformDictionaryWord(dst, word []byte, length int, transforms *transforms, transformIdx int) int {
	idx := 0
	prefix := transforms.prefixSuffix[transforms.prefixSuffixMap[transforms.transforms[transformIdx*3]]:]
	typ := transforms.transforms[transformIdx*3+1]
	suffix := transforms.prefixSuffix[transforms.prefixSuffixMap[transforms.transforms[transformIdx*3+2]]:]

	prefixLen := int(prefix[0])
	for _, b := range prefix[1 : 1+prefixLen] {
		dst[idx] = b
		idx++
	}

	t := int(typ)
	skip := 0
	if t <= transformOmitLast9 {
		length -= t
	} else if t >= transformOmitFirst1 && t <= transformOmitFirst9 {
		skip = t - (transformOmitFirst1 - 1)
		length -= skip
	}
	// A short word can be omitted entirely. Do not form a slice past its end.
	for i := 0; i < length; i++ {
		dst[idx] = word[skip+i]
		idx++
	}
	if t == transformUppercaseFirst {
		toUpperCase(dst[idx-length:])
	} else if t == transformUppercaseAll {
		uppercase := dst[idx-length:]
		for length > 0 {
			step := toUpperCase(uppercase)
			uppercase = uppercase[step:]
			length -= step
		}
	}

	suffixLen := int(suffix[0])
	for _, b := range suffix[1 : 1+suffixLen] {
		dst[idx] = b
		idx++
	}
	return idx
}
