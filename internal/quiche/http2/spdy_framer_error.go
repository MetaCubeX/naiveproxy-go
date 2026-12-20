// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/core/http2_frame_decoder_adapter.{h,cc} in NaiveProxy v154.0.8037.49-5.

package http2

import "github.com/metacubex/naiveproxy-go/internal/quiche/http2/hpack"

type SpdyState uint8

const (
	StateError SpdyState = iota
	ReadyForFrame
	FrameComplete
	ReadingCommonHeader
	ControlFramePayload
	ReadDataFramePaddingLength
	ConsumePadding
	IgnoreRemainingPayload
	ForwardStreamFrame
	// The adapter reports the preceding states. Keep the remaining
	// SpdyState values in their original order for the visitor API.
	ControlFrameBeforeHeaderBlock
	ControlFrameHeaderBlock
	GoAwayFramePayload
	SettingsFrameHeader
	SettingsFramePayload
	AltSvcFramePayload
	ExtensionFramePayload
)

type FramerError uint8

const (
	NoError FramerError = iota
	InvalidStreamID
	InvalidControlFrame
	ControlPayloadTooLarge
	DecompressFailure
	InvalidPadding
	InvalidDataFrameFlags
	UnexpectedFrame
	InternalFramerError
	InvalidControlFrameSize
	OversizedPayload
	HpackIndexVarintError
	HpackNameLengthVarintError
	HpackValueLengthVarintError
	HpackNameTooLong
	HpackValueTooLong
	HpackNameHuffmanError
	HpackValueHuffmanError
	HpackMissingDynamicTableSizeUpdate
	HpackInvalidIndex
	HpackInvalidNameIndex
	HpackDynamicTableSizeUpdateNotAllowed
	HpackInitialDynamicTableSizeUpdateIsAboveLowWaterMark
	HpackDynamicTableSizeUpdateIsAboveAcknowledgedSetting
	HpackTruncatedBlock
	HpackFragmentTooLong
	HpackCompressedHeaderSizeExceedsLimit
	StopProcessing
	lastError
)

func hpackDecodingErrorToSpdyFramerError(err hpack.HpackDecodingError) FramerError {
	switch err {
	case hpack.OK:
		return NoError
	case hpack.IndexVarintError:
		return HpackIndexVarintError
	case hpack.NameLengthVarintError:
		return HpackNameLengthVarintError
	case hpack.ValueLengthVarintError:
		return HpackValueLengthVarintError
	case hpack.NameTooLong:
		return HpackNameTooLong
	case hpack.ValueTooLong:
		return HpackValueTooLong
	case hpack.NameHuffmanError:
		return HpackNameHuffmanError
	case hpack.ValueHuffmanError:
		return HpackValueHuffmanError
	case hpack.MissingDynamicTableSizeUpdate:
		return HpackMissingDynamicTableSizeUpdate
	case hpack.InvalidIndex:
		return HpackInvalidIndex
	case hpack.InvalidNameIndex:
		return HpackInvalidNameIndex
	case hpack.DynamicTableSizeUpdateNotAllowed:
		return HpackDynamicTableSizeUpdateNotAllowed
	case hpack.InitialDynamicTableSizeUpdateIsAboveLowWaterMark:
		return HpackInitialDynamicTableSizeUpdateIsAboveLowWaterMark
	case hpack.DynamicTableSizeUpdateIsAboveAcknowledgedSetting:
		return HpackDynamicTableSizeUpdateIsAboveAcknowledgedSetting
	case hpack.TruncatedBlock:
		return HpackTruncatedBlock
	case hpack.FragmentTooLong:
		return HpackFragmentTooLong
	case hpack.CompressedHeaderSizeExceedsLimit:
		return HpackCompressedHeaderSizeExceedsLimit
	}
	return DecompressFailure
}

func (e FramerError) Error() string {
	switch e {
	case NoError:
		return "NO_ERROR"
	case InvalidStreamID:
		return "INVALID_STREAM_ID"
	case InvalidControlFrame:
		return "INVALID_CONTROL_FRAME"
	case ControlPayloadTooLarge:
		return "CONTROL_PAYLOAD_TOO_LARGE"
	case DecompressFailure:
		return "DECOMPRESS_FAILURE"
	case InvalidPadding:
		return "INVALID_PADDING"
	case InvalidDataFrameFlags:
		return "INVALID_DATA_FRAME_FLAGS"
	case UnexpectedFrame:
		return "UNEXPECTED_FRAME"
	case InternalFramerError:
		return "INTERNAL_FRAMER_ERROR"
	case InvalidControlFrameSize:
		return "INVALID_CONTROL_FRAME_SIZE"
	case OversizedPayload:
		return "OVERSIZED_PAYLOAD"
	case HpackIndexVarintError:
		return "HPACK_INDEX_VARINT_ERROR"
	case HpackNameLengthVarintError:
		return "HPACK_NAME_LENGTH_VARINT_ERROR"
	case HpackValueLengthVarintError:
		return "HPACK_VALUE_LENGTH_VARINT_ERROR"
	case HpackNameTooLong:
		return "HPACK_NAME_TOO_LONG"
	case HpackValueTooLong:
		return "HPACK_VALUE_TOO_LONG"
	case HpackNameHuffmanError:
		return "HPACK_NAME_HUFFMAN_ERROR"
	case HpackValueHuffmanError:
		return "HPACK_VALUE_HUFFMAN_ERROR"
	case HpackMissingDynamicTableSizeUpdate:
		return "HPACK_MISSING_DYNAMIC_TABLE_SIZE_UPDATE"
	case HpackInvalidIndex:
		return "HPACK_INVALID_INDEX"
	case HpackInvalidNameIndex:
		return "HPACK_INVALID_NAME_INDEX"
	case HpackDynamicTableSizeUpdateNotAllowed:
		return "HPACK_DYNAMIC_TABLE_SIZE_UPDATE_NOT_ALLOWED"
	case HpackInitialDynamicTableSizeUpdateIsAboveLowWaterMark:
		return "HPACK_INITIAL_DYNAMIC_TABLE_SIZE_UPDATE_IS_ABOVE_LOW_WATER_MARK"
	case HpackDynamicTableSizeUpdateIsAboveAcknowledgedSetting:
		return "HPACK_DYNAMIC_TABLE_SIZE_UPDATE_IS_ABOVE_ACKNOWLEDGED_SETTING"
	case HpackTruncatedBlock:
		return "HPACK_TRUNCATED_BLOCK"
	case HpackFragmentTooLong:
		return "HPACK_FRAGMENT_TOO_LONG"
	case HpackCompressedHeaderSizeExceedsLimit:
		return "HPACK_COMPRESSED_HEADER_SIZE_EXCEEDS_LIMIT"
	case StopProcessing:
		return "STOP_PROCESSING"
	case lastError:
		return "UNKNOWN_ERROR"
	}
	return "UNKNOWN_ERROR"
}
