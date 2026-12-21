// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/filter/zstd_source_stream.cc in NaiveProxy v154.0.8037.49-5.

package filter

import (
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/zstd"
)

type zstdDecodingStatus int

const (
	zstdDecodingInProgress zstdDecodingStatus = iota
	zstdEndOfFrame
	zstdDecodingError
)

type zstdSourceStream struct {
	filterSourceStream
	dctx                         *zstd.DStream
	decodingStatus               zstdDecodingStatus
	decodingResult               uint
	consumedBytes, producedBytes uint
}

func newZstdSourceStream(upstream SourceStream) *zstdSourceStream {
	source := &zstdSourceStream{decodingStatus: zstdDecodingInProgress}
	source.filterSourceStream = newFilterSourceStream(Zstd, upstream, source)
	// Without an external dictionary Chromium limits the window to 8 MiB.
	const windowLogMax = 23
	source.dctx = zstd.CreateDCtxAdvanced()
	source.dctx.SetParameter(zstd.WindowLogMax, windowLogMax)
	return source
}

func (s *zstdSourceStream) filterData(output, input []byte, upstreamEndReached bool) (int, int, error) {
	var result, inputPos, outputPos int
	for {
		prevInputPos := inputPos
		var used, written int
		used, written, result = s.dctx.DecompressStream(input[inputPos:], output[outputPos:])
		inputPos += used
		outputPos += written
		if result < 0 {
			break
		}
		if inputPos == prevInputPos && outputPos == 0 {
			break
		}
		if outputPos != 0 || inputPos >= len(input) {
			break
		}
	}
	s.decodingResult = uint(result)
	s.producedBytes += uint(outputPos)
	s.consumedBytes += uint(inputPos)
	if result < 0 {
		s.decodingStatus = zstdDecodingError
		if result == zstd.ErrWindowTooLarge {
			return inputPos, 0, base.ERR_ZSTD_WINDOW_SIZE_TOO_BIG
		}
		return inputPos, 0, base.ERR_CONTENT_DECODING_FAILED
	}
	if outputPos == 0 && inputPos < len(input) {
		s.decodingStatus = zstdDecodingError
		return inputPos, 0, base.ERR_CONTENT_DECODING_FAILED
	}
	if inputPos < len(input) {
		return inputPos, outputPos, nil
	}
	if result != 0 {
		if upstreamEndReached {
			s.decodingStatus = zstdDecodingError
		}
	} else {
		s.decodingStatus = zstdEndOfFrame
	}
	return inputPos, outputPos, nil
}

func createZstdSourceStream(previous SourceStream) *filterSourceStream {
	return &newZstdSourceStream(previous).filterSourceStream
}
