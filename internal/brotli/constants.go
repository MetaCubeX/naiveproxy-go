// Copyright 2016 Google Inc. All Rights Reserved.
// MIT license. See licenses/brotli.txt.
// Go translation of third_party/brotli/common/constants.h in NaiveProxy v154.0.8037.49-5.

package brotli

const (
	numLiteralSymbols  = 256
	numCommandSymbols  = 704
	numBlockLenSymbols = 26

	repeatPreviousCodeLength  = 16
	repeatZeroCodeLength      = 17
	codeLengthCodes           = repeatZeroCodeLength + 1
	initialRepeatedCodeLength = 8

	largeMaxWBits         = 30
	numDistanceShortCodes = 16
	maxDistanceBits       = 24
	maxAllowedDistance    = 0x7ffffffc

	literalContextBits  = 6
	distanceContextBits = 2
	windowGap           = 16
)

func distanceAlphabetSize(npostfix, ndirect, maxNBits int) int {
	return numDistanceShortCodes + ndirect + (maxNBits << (npostfix + 1))
}
