// Copyright (c) 2009, 2010, 2013-2016 by the Brotli Authors.
// MIT license. See licenses/brotli.txt.
// Go translation of third_party/brotli/common/dictionary.{c,h} in NaiveProxy v154.0.8037.49-5.

package brotli

// third_party/brotli/include/brotli/shared_dictionary.h
const (
	sharedMinDictionaryWordLength = 4
	sharedMaxDictionaryWordLength = 31
)

type dictionary struct {
	sizeBitsByLength [32]byte
	offsetsByLength  [32]uint32
	data             []byte
}
