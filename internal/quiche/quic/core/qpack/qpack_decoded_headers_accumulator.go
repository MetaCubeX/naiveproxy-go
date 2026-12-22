// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_decoded_headers_accumulator.{h,cc} in NaiveProxy v154.0.8037.49-5.

package qpack

// quic_header_size_limit_includes_overhead in quiche/common/quiche_protocol_flags_list.h.
const quicHeaderSizeLimitIncludesOverhead = true

type DecodedHeadersVisitor interface {
	OnHeadersDecoded(headers QuicHeaderList, headerListSizeLimitExceeded bool)
	OnHeaderDecodingError(errorCode ErrorCode, errorMessage string)
}

type DecodedHeadersAccumulator struct {
	decoder                                  *ProgressiveDecoder
	visitor                                  DecodedHeadersVisitor
	maxHeaderListSize                        uint64
	uncompressedHeaderBytesIncludingOverhead uint64
	quicHeaderList                           QuicHeaderList
	uncompressedHeaderBytesWithoutOverhead   uint64
	compressedHeaderBytes                    uint64
	headerListSizeLimitExceeded              bool
	headersDecoded                           bool
	errorDetected                            bool
}

func NewDecodedHeadersAccumulator(id uint32, qpackDecoder *QpackDecoder, visitor DecodedHeadersVisitor, maxHeaderListSize uint64) *DecodedHeadersAccumulator {
	a := new(DecodedHeadersAccumulator)
	a.decoder = qpackDecoder.CreateProgressiveDecoder(id, maxHeaderListSize, a)
	a.visitor = visitor
	a.maxHeaderListSize = maxHeaderListSize
	return a
}

func (a *DecodedHeadersAccumulator) Close() { a.decoder.Close() }

func (a *DecodedHeadersAccumulator) OnHeaderDecoded(name, value string) {
	a.uncompressedHeaderBytesWithoutOverhead += uint64(len(name)) + uint64(len(value))
	if a.headerListSizeLimitExceeded {
		return
	}
	a.uncompressedHeaderBytesIncludingOverhead += uint64(len(name)) + uint64(len(value)) + QpackEntrySizeOverhead
	uncompressedHeaderBytes := a.uncompressedHeaderBytesWithoutOverhead
	if quicHeaderSizeLimitIncludesOverhead {
		uncompressedHeaderBytes = a.uncompressedHeaderBytesIncludingOverhead
	}
	if uncompressedHeaderBytes > a.maxHeaderListSize {
		a.headerListSizeLimitExceeded = true
	}
	a.quicHeaderList.OnHeader(name, value)
}

func (a *DecodedHeadersAccumulator) OnDecodingCompleted() {
	a.headersDecoded = true
	a.quicHeaderList.OnHeaderBlockEnd(a.uncompressedHeaderBytesWithoutOverhead, a.compressedHeaderBytes)
	headers := a.quicHeaderList
	a.quicHeaderList.Clear()
	a.visitor.OnHeadersDecoded(headers, a.headerListSizeLimitExceeded)
}

func (a *DecodedHeadersAccumulator) OnDecodingErrorDetected(errorCode ErrorCode, errorMessage string) {
	a.errorDetected = true
	a.visitor.OnHeaderDecodingError(errorCode, errorMessage)
}

func (a *DecodedHeadersAccumulator) Decode(data []byte) {
	a.compressedHeaderBytes += uint64(len(data))
	a.decoder.Decode(data)
}

func (a *DecodedHeadersAccumulator) EndHeaderBlock() {
	if a.decoder == nil {
		return
	}
	a.decoder.EndHeaderBlock()
}
