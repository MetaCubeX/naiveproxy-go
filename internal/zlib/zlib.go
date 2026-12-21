// Copyright (C) 1995-2026 Jean-loup Gailly, Mark Adler
// Modified for Go, see licenses/zlib.txt.
// Go translation of third_party/zlib/zlib.h in NaiveProxy v154.0.8037.49-5.

package zlib

// Stream owns its inflate_state in the same allocation. Do not copy a
// Stream. Its state and decode tables point back into the original.
// The caller supplies next_in and next_out separately on each Inflate.
type Stream struct {
	totalIn, totalOut uint64
	msg               string
	state             inflateState
	dataType          int
	adler             uint32
}

const deflated = 8

// Chromium uses inflateInit for deflate, inflateInit2(-MAX_WBITS) after
// parsing the HTTP gzip header itself, and Z_NO_FLUSH in both cases.
const (
	OK          = 0
	StreamEnd   = 1
	NeedDict    = 2
	StreamError = -2
	DataError   = -3
	BufError    = -5
)
