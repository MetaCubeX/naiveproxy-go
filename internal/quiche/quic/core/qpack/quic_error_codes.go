// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_error_codes.h in NaiveProxy v154.0.8037.49-5.

package qpack

type ErrorCode uint32

const (
	InternalError       ErrorCode = 1
	DecompressionFailed ErrorCode = 126
)
const (
	EncoderStreamIntegerTooLarge ErrorCode = 174 + iota
	EncoderStreamStringLiteralTooLong
	EncoderStreamHuffmanEncodingError
	EncoderStreamInvalidStaticEntry
	EncoderStreamErrorInsertingStatic
	EncoderStreamInsertionInvalidRelativeIndex
	EncoderStreamInsertionDynamicEntryNotFound
	EncoderStreamErrorInsertingDynamic
	EncoderStreamErrorInsertingLiteral
	EncoderStreamDuplicateInvalidRelativeIndex
	EncoderStreamDuplicateDynamicEntryNotFound
	EncoderStreamSetDynamicTableCapacity
	DecoderStreamIntegerTooLarge
	DecoderStreamInvalidZeroIncrement
	DecoderStreamIncrementOverflow
	DecoderStreamImpossibleInsertCount
	DecoderStreamIncorrectAcknowledgement
)
