// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/filter/gzip_source_stream.cc in NaiveProxy v154.0.8037.49-5.

package filter

import (
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/zlib"
)

type inputState int

const (
	stateStart inputState = iota
	stateGzipHeader
	stateSniffingDeflateHeader
	stateReplayData
	stateCompressedBody
	stateGzipFooter
	stateIgnoringExtraBytes
)

const maxZlibHeaderSniffBytes = 1000

type gzipSourceStream struct {
	filterSourceStream
	zlibStream              *zlib.Stream
	replayData              []byte
	gzipHeader              gzipHeader
	gzipFooterBytesLeft     uint
	inputState, replayState inputState
}

func createGzipSourceStream(upstream SourceStream, typ SourceStreamType) *filterSourceStream {
	source := &gzipSourceStream{inputState: stateStart, replayState: stateCompressedBody}
	source.filterSourceStream = newFilterSourceStream(typ, upstream, source)
	source.gzipHeader.reset()
	if !source.init() {
		return nil
	}
	return &source.filterSourceStream
}

func (s *gzipSourceStream) init() bool {
	s.zlibStream = new(zlib.Stream)
	var ret int
	if s.typ == Gzip {
		ret = s.zlibStream.Init2(-zlib.MaxWBits)
	} else {
		ret = s.zlibStream.Init()
	}
	return ret == zlib.OK
}

func (s *gzipSourceStream) filterData(outputBuffer, inputBuffer []byte, upstreamEndReached bool) (int, int, error) {
	inputData := inputBuffer
	bytesOut := 0
	for len(inputData) > 0 && bytesOut < len(outputBuffer) {
		state := s.inputState
		switch state {
		case stateStart:
			if s.typ == Deflate {
				s.inputState = stateSniffingDeflateHeader
				break
			}
			s.inputState = stateGzipHeader

		case stateGzipHeader:
			const gzipFooterBytes = 8
			status, headerEnd := s.gzipHeader.readMore(inputData)
			if status == incompleteHeader {
				inputData = inputData[len(inputData):]
			} else if status == completeHeader {
				s.gzipFooterBytesLeft = gzipFooterBytes
				inputData = inputData[headerEnd:]
				s.inputState = stateCompressedBody
			} else if status == invalidHeader {
				return 0, 0, base.ERR_CONTENT_DECODING_FAILED
			}

		case stateSniffingDeflateHeader:
			bytesUsed, n, ret := s.zlibStream.Inflate(inputData, outputBuffer)
			if ret != zlib.StreamEnd && ret != zlib.OK {
				if !s.insertZlibHeader() {
					return 0, 0, base.ERR_CONTENT_DECODING_FAILED
				}
				s.inputState = stateReplayData
				break
			}
			bytesOut = n
			if bytesOut > 0 || bytesUsed+len(s.replayData) >= maxZlibHeaderSniffBytes || ret == zlib.StreamEnd {
				s.replayData = nil
				if ret == zlib.StreamEnd {
					s.inputState = stateGzipFooter
				} else {
					s.inputState = stateCompressedBody
				}
			} else {
				s.replayData = append(s.replayData, inputData[:bytesUsed]...)
			}
			inputData = inputData[bytesUsed:]

		case stateReplayData:
			if len(s.replayData) == 0 {
				s.inputState = s.replayState
				break
			}
			s.inputState = s.replayState
			bytesUsed, n, err := s.filterData(outputBuffer, s.replayData, upstreamEndReached)
			s.replayData = s.replayData[bytesUsed:]
			s.replayState = s.inputState
			s.inputState = stateReplayData
			if err != nil || n != 0 {
				return 0, n, err
			}

		case stateCompressedBody:
			bytesUsed, n, ret := s.zlibStream.Inflate(inputData, outputBuffer)
			if ret != zlib.StreamEnd && ret != zlib.OK {
				return 0, 0, base.ERR_CONTENT_DECODING_FAILED
			}
			bytesOut = n
			inputData = inputData[bytesUsed:]
			if ret == zlib.StreamEnd {
				s.inputState = stateGzipFooter
			}

		case stateGzipFooter:
			toRead := s.gzipFooterBytesLeft
			if toRead > uint(len(inputData)) {
				toRead = uint(len(inputData))
			}
			s.gzipFooterBytesLeft -= toRead
			inputData = inputData[toRead:]
			if s.gzipFooterBytesLeft == 0 {
				s.inputState = stateIgnoringExtraBytes
			}

		case stateIgnoringExtraBytes:
			inputData = inputData[len(inputData):]
		}
	}
	return len(inputBuffer) - len(inputData), bytesOut, nil
}

func (s *gzipSourceStream) insertZlibHeader() bool {
	dummyHeader := [...]byte{0x78, 0x01}
	var dummyOutput [4]byte
	s.zlibStream.Reset()
	_, _, ret := s.zlibStream.Inflate(dummyHeader[:], dummyOutput[:])
	return ret == zlib.OK
}
