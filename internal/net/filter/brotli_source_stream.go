// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/filter/brotli_source_stream.cc in NaiveProxy v154.0.8037.49-5.

package filter

import (
	"github.com/metacubex/naiveproxy-go/internal/brotli"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

type decodingStatus int

const (
	decodingInProgress decodingStatus = iota
	decodingDone
	decodingError
)

type brotliSourceStream struct {
	filterSourceStream
	brotliState                  *brotli.Decoder
	decodingStatus               decodingStatus
	consumedBytes, producedBytes uint
}

func newBrotliSourceStream(upstream SourceStream) *brotliSourceStream {
	source := &brotliSourceStream{decodingStatus: decodingInProgress}
	source.filterSourceStream = newFilterSourceStream(Brotli, upstream, source)
	source.brotliState = brotli.CreateInstance()
	return source
}

func (s *brotliSourceStream) filterData(output, input []byte, _ bool) (int, int, error) {
	if s.decodingStatus == decodingDone {
		return len(input), 0, nil
	}
	if s.decodingStatus != decodingInProgress {
		return 0, 0, base.ERR_CONTENT_DECODING_FAILED
	}
	bytesUsed, bytesWritten, result := s.brotliState.DecompressStream(input, output)
	s.producedBytes += uint(bytesWritten)
	s.consumedBytes += uint(bytesUsed)
	switch result {
	case brotli.ResultNeedsMoreOutput:
		return bytesUsed, bytesWritten, nil
	case brotli.ResultSuccess:
		s.decodingStatus = decodingDone
		return len(input), bytesWritten, nil
	case brotli.ResultNeedsMoreInput:
		s.decodingStatus = decodingInProgress
		return bytesUsed, bytesWritten, nil
	default:
		s.decodingStatus = decodingError
		return bytesUsed, 0, base.ERR_CONTENT_DECODING_FAILED
	}
}

func createBrotliSourceStream(previous SourceStream) *filterSourceStream {
	return &newBrotliSourceStream(previous).filterSourceStream
}
