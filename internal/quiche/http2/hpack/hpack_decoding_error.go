// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/decoder/hpack_decoding_error.{h,cc} in NaiveProxy v154.0.8037.49-5.

package hpack

type HpackDecodingError uint8

const (
	OK HpackDecodingError = iota
	IndexVarintError
	NameLengthVarintError
	ValueLengthVarintError
	NameTooLong
	ValueTooLong
	NameHuffmanError
	ValueHuffmanError
	MissingDynamicTableSizeUpdate
	InvalidIndex
	InvalidNameIndex
	DynamicTableSizeUpdateNotAllowed
	InitialDynamicTableSizeUpdateIsAboveLowWaterMark
	DynamicTableSizeUpdateIsAboveAcknowledgedSetting
	TruncatedBlock
	FragmentTooLong
	CompressedHeaderSizeExceedsLimit
)

func (e HpackDecodingError) Error() string {
	switch e {
	case OK:
		return "No error detected"
	case IndexVarintError:
		return "Index varint beyond implementation limit"
	case NameLengthVarintError:
		return "Name length varint beyond implementation limit"
	case ValueLengthVarintError:
		return "Value length varint beyond implementation limit"
	case NameTooLong:
		return "Name length exceeds buffer limit"
	case ValueTooLong:
		return "Value length exceeds buffer limit"
	case NameHuffmanError:
		return "Name Huffman encoding error"
	case ValueHuffmanError:
		return "Value Huffman encoding error"
	case MissingDynamicTableSizeUpdate:
		return "Missing dynamic table size update"
	case InvalidIndex:
		return "Invalid index in indexed header field representation"
	case InvalidNameIndex:
		return "Invalid index in literal header field with indexed name representation"
	case DynamicTableSizeUpdateNotAllowed:
		return "Dynamic table size update not allowed"
	case InitialDynamicTableSizeUpdateIsAboveLowWaterMark:
		return "Initial dynamic table size update is above low water mark"
	case DynamicTableSizeUpdateIsAboveAcknowledgedSetting:
		return "Dynamic table size update is above acknowledged setting"
	case TruncatedBlock:
		return "Block ends in the middle of an instruction"
	case FragmentTooLong:
		return "Incoming data fragment exceeds buffer limit"
	case CompressedHeaderSizeExceedsLimit:
		return "Total compressed HPACK data size exceeds limit"
	}
	return "invalid HpackDecodingError value"
}
