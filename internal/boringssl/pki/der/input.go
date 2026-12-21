// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/input.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package der

import "bytes"

// Input is a borrowed, read-only span of encoded data. It must outlive the parser.
type Input []byte

func (in Input) Size() int                { return len(in) }
func (in Input) Empty() bool              { return len(in) == 0 }
func (in Input) Front() byte              { return in[0] }
func (in Input) Back() byte               { return in[len(in)-1] }
func (in Input) Subspan(pos, n int) Input { return in[pos:len(in):len(in)][:n:n] }
func (in Input) First(n int) Input        { return in.Subspan(0, n) }
func (in Input) Last(n int) Input         { return in[len(in)-n : len(in) : len(in)] }
func (in Input) Equal(rhs Input) bool     { return bytes.Equal(in, rhs) }
func (in Input) NotEqual(rhs Input) bool  { return !in.Equal(rhs) }

func (in Input) Less(rhs Input) bool {
	i := 0
	for ; i < len(in) && i < len(rhs); i++ {
		if in[i] < rhs[i] {
			return true
		} else if rhs[i] < in[i] {
			return false
		}
	}
	return i != len(rhs)
}

type ByteReader struct{ data Input }

func NewByteReader(in Input) ByteReader { return ByteReader{in} }

// ReadOctet is ByteReader::ReadByte. Its output parameter and boolean
// return differ from Go's io.ByteReader contract.
func (r *ByteReader) ReadOctet(out *byte) bool {
	if !r.HasMore() {
		return false
	}
	*out = r.data[0]
	r.advance(1)
	return true
}

func (r *ByteReader) ReadBytes(n int, out *Input) bool {
	if n < 0 || n > r.data.Size() {
		return false
	}
	*out = r.data.First(n)
	r.advance(n)
	return true
}

func (r ByteReader) BytesLeft() int { return r.data.Size() }
func (r ByteReader) HasMore() bool  { return !r.data.Empty() }
func (r *ByteReader) advance(n int) { r.data = r.data[n:] }
