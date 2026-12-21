// Copyright (C) 1995-2019 Mark Adler
// Modified for Go, see licenses/zlib.txt.
// Go translation of third_party/zlib/inflate.h in NaiveProxy v154.0.8037.49-5.

package zlib

type mode int

const (
	head mode = iota + 16180
	flags
	timeField
	osField
	exlen
	extra
	name
	comment
	hcrc
	dictID
	dict
	blockType
	typeDo
	stored
	copyStart
	copying
	table
	lenLens
	codeLens
	lenStart
	lengthCode
	lenExt
	distCode
	distExt
	match
	literal
	check
	length
	done
	bad
)

// Gzip framing belongs to net/filter and preset dictionaries are never set.
type inflateState struct {
	strm                       *Stream
	mode                       mode
	last                       bool
	wrap, dmax                 int
	check                      uint32
	wbits, wsize, whave, wnext int
	window                     []byte
	hold                       uint64
	bits                       int
	length, offset, extra      int
	lencode, distcode          []code
	lenbits, distbits          int
	ncode, nlen, ndist, have   int
	next                       []code
	lens                       [320]uint16
	work                       [288]uint16
	codes                      [enough]code
	back, was                  int
}
