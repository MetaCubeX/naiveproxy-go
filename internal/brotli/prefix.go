// Copyright 2013 Google Inc. All Rights Reserved.
// MIT license. See licenses/brotli.txt.
// Go translation of third_party/brotli/dec/prefix.h in NaiveProxy v154.0.8037.49-5.

package brotli

type cmdLUTElement struct {
	insertLenExtraBits byte
	copyLenExtraBits   byte
	distanceCode       int8
	context            byte
	insertLenOffset    uint16
	copyLenOffset      uint16
}
