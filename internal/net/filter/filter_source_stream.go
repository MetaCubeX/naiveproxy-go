// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/filter/filter_source_stream.cc in NaiveProxy v154.0.8037.49-5.

// Package filter decodes HTTP content encodings on proxy preamble responses.
package filter

import (
	"sort"
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/base"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
)

const bufferSize = 32 * 1024

type decoder interface {
	filterData(output, input []byte, eof bool) (consumed, written int, err error)
}

type sourceState int

const (
	stateNone sourceState = iota
	stateReadData
	stateReadDataComplete
	stateFilterData
)

type filterSourceStream struct {
	typ                  SourceStreamType
	upstream             SourceStream
	decoder              decoder
	nextState            sourceState
	inputBuffer          []byte
	drainableInputBuffer netbase.DrainableIOBuffer
	outputBuffer         []byte
	callback             func(int, error)
	upstreamEndReached   bool
}

func newFilterSourceStream(typ SourceStreamType, upstream SourceStream, d decoder) filterSourceStream {
	return filterSourceStream{typ: typ, upstream: upstream, decoder: d}
}

func (s *filterSourceStream) ReadData(outputBuffer []byte, callback func(int, error)) (int, error) {
	if len(outputBuffer) == 0 {
		return 0, nil
	}
	if s.inputBuffer == nil {
		s.inputBuffer = make([]byte, bufferSize)
		s.nextState = stateReadData
	} else {
		s.nextState = stateFilterData
	}
	s.outputBuffer = outputBuffer
	n, err := s.doLoop(0, nil)
	if err == netbase.ERR_IO_PENDING {
		s.callback = callback
	} else {
		s.outputBuffer = nil
	}
	return n, err
}

func (s *filterSourceStream) onIOComplete(n int, err error) {
	n, err = s.doLoop(n, err)
	if err == netbase.ERR_IO_PENDING {
		return
	}
	s.outputBuffer = nil
	callback := s.callback
	s.callback = nil
	callback(n, err)
}

// The entries of kEncodingMap in the order used by MakeFixedFlatMap.
var encodingMap = [...]struct {
	name string
	typ  SourceStreamType
}{
	{"", None},
	{"br", Brotli},
	{"deflate", Deflate},
	{"gzip", Gzip},
	{"x-gzip", Gzip},
	{"zstd", Zstd},
}

func parseEncodingType(encoding string) SourceStreamType {
	lowerEncoding := base.ToLowerASCII(encoding)
	encodingType, found := sort.Find(len(encodingMap), func(i int) int {
		return strings.Compare(lowerEncoding, encodingMap[i].name)
	})
	if !found {
		return Unknown
	}
	return encodingMap[encodingType].typ
}

type responseHeaders interface {
	EnumerateHeader(iter *int, name string) (string, bool)
}

func GetContentEncodingTypes(headers responseHeaders) []SourceStreamType {
	var types []SourceStreamType
	iter := 0
	for {
		typ, ok := headers.EnumerateHeader(&iter, "Content-Encoding")
		if !ok {
			break
		}
		sourceType := parseEncodingType(typ)
		switch sourceType {
		case Brotli, Deflate, Gzip, Zstd:
			types = append(types, sourceType)
		case None:
			return nil
		case Unknown:
			return nil
		}
	}
	return types
}

func CreateDecodingSourceStream(upstream SourceStream, types []SourceStreamType) SourceStream {
	for i := len(types) - 1; i >= 0; i-- {
		typ := types[i]
		var downstream *filterSourceStream
		switch typ {
		case Brotli:
			downstream = createBrotliSourceStream(upstream)
		case Gzip, Deflate:
			downstream = createGzipSourceStream(upstream, typ)
		case Zstd:
			downstream = createZstdSourceStream(upstream)
		case None, Unknown:
			return nil
		}
		if downstream == nil {
			return nil
		}
		upstream = downstream
	}
	return upstream
}

func (s *filterSourceStream) doLoop(n int, err error) (int, error) {
	for {
		state := s.nextState
		s.nextState = stateNone
		switch state {
		case stateReadData:
			n, err = s.doReadData()
		case stateReadDataComplete:
			err = s.doReadDataComplete(n, err)
		case stateFilterData:
			n, err = s.doFilterData()
		default:
			return 0, netbase.ERR_UNEXPECTED
		}
		if err == netbase.ERR_IO_PENDING || s.nextState == stateNone {
			return n, err
		}
	}
}

func (s *filterSourceStream) doReadData() (int, error) {
	s.nextState = stateReadDataComplete
	return s.upstream.ReadData(s.inputBuffer, s.onIOComplete)
}

func (s *filterSourceStream) doReadDataComplete(n int, err error) error {
	if err == nil {
		s.drainableInputBuffer = netbase.NewDrainableIOBuffer(s.inputBuffer[:n])
		s.nextState = stateFilterData
	}
	if n <= 0 {
		s.upstreamEndReached = true
	}
	return err
}

func (s *filterSourceStream) doFilterData() (int, error) {
	consumedBytes, bytesOutput, err := s.decoder.filterData(
		s.outputBuffer, s.drainableInputBuffer.Data(), s.upstreamEndReached)
	if consumedBytes > 0 {
		s.drainableInputBuffer.DidConsume(consumedBytes)
	}
	if err != nil {
		return 0, err
	}
	if bytesOutput != 0 {
		return bytesOutput, nil
	}
	if s.needMoreData() {
		s.nextState = stateReadData
	}
	return 0, nil
}

func (s *filterSourceStream) needMoreData() bool {
	return !s.upstreamEndReached
}
