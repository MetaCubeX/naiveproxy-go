// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/core/http2_frame_decoder_adapter.{h,cc} in NaiveProxy v154.0.8037.49-5.

// Package http2 encodes and validates HTTP/2 frames using QUICHE wire formats.
package http2

import (
	"encoding/binary"

	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/hpack"
)

const (
	hasPriorityFields    = true
	notHasPriorityFields = false
)

func isPaddable(frameType decoder.FrameType) bool {
	return frameType == decoder.Data || frameType == decoder.Headers || frameType == decoder.PushPromise
}

func toSpdyFrameType(frameType decoder.FrameType) decoder.FrameType {
	return parseFrameType(byte(frameType))
}

func toSpdyPingID(ping decoder.PingFields) uint64 {
	return binary.BigEndian.Uint64(ping[:])
}

type SpdyState uint8

const (
	SPDY_ERROR SpdyState = iota
	SPDY_READY_FOR_FRAME
	SPDY_FRAME_COMPLETE
	SPDY_READING_COMMON_HEADER
	SPDY_CONTROL_FRAME_PAYLOAD
	SPDY_READ_DATA_FRAME_PADDING_LENGTH
	SPDY_CONSUME_PADDING
	SPDY_IGNORE_REMAINING_PAYLOAD
	SPDY_FORWARD_STREAM_FRAME
	// The adapter reports the preceding states. Keep the remaining
	// SpdyState values in their original order for the visitor API.
	SPDY_CONTROL_FRAME_BEFORE_HEADER_BLOCK
	SPDY_CONTROL_FRAME_HEADER_BLOCK
	SPDY_GOAWAY_FRAME_PAYLOAD
	SPDY_SETTINGS_FRAME_HEADER
	SPDY_SETTINGS_FRAME_PAYLOAD
	SPDY_ALTSVC_FRAME_PAYLOAD
	SPDY_EXTENSION_FRAME_PAYLOAD
)

type SpdyFramerError uint8

const (
	SPDY_NO_ERROR SpdyFramerError = iota
	SPDY_INVALID_STREAM_ID
	SPDY_INVALID_CONTROL_FRAME
	SPDY_CONTROL_PAYLOAD_TOO_LARGE
	SPDY_DECOMPRESS_FAILURE
	SPDY_INVALID_PADDING
	SPDY_INVALID_DATA_FRAME_FLAGS
	SPDY_UNEXPECTED_FRAME
	SPDY_INTERNAL_FRAMER_ERROR
	SPDY_INVALID_CONTROL_FRAME_SIZE
	SPDY_OVERSIZED_PAYLOAD
	SPDY_HPACK_INDEX_VARINT_ERROR
	SPDY_HPACK_NAME_LENGTH_VARINT_ERROR
	SPDY_HPACK_VALUE_LENGTH_VARINT_ERROR
	SPDY_HPACK_NAME_TOO_LONG
	SPDY_HPACK_VALUE_TOO_LONG
	SPDY_HPACK_NAME_HUFFMAN_ERROR
	SPDY_HPACK_VALUE_HUFFMAN_ERROR
	SPDY_HPACK_MISSING_DYNAMIC_TABLE_SIZE_UPDATE
	SPDY_HPACK_INVALID_INDEX
	SPDY_HPACK_INVALID_NAME_INDEX
	SPDY_HPACK_DYNAMIC_TABLE_SIZE_UPDATE_NOT_ALLOWED
	SPDY_HPACK_INITIAL_DYNAMIC_TABLE_SIZE_UPDATE_IS_ABOVE_LOW_WATER_MARK
	SPDY_HPACK_DYNAMIC_TABLE_SIZE_UPDATE_IS_ABOVE_ACKNOWLEDGED_SETTING
	SPDY_HPACK_TRUNCATED_BLOCK
	SPDY_HPACK_FRAGMENT_TOO_LONG
	SPDY_HPACK_COMPRESSED_HEADER_SIZE_EXCEEDS_LIMIT
	SPDY_STOP_PROCESSING
	LAST_ERROR
)

func hpackDecodingErrorToSpdyFramerError(err hpack.HpackDecodingError) SpdyFramerError {
	switch err {
	case hpack.OK:
		return SPDY_NO_ERROR
	case hpack.IndexVarintError:
		return SPDY_HPACK_INDEX_VARINT_ERROR
	case hpack.NameLengthVarintError:
		return SPDY_HPACK_NAME_LENGTH_VARINT_ERROR
	case hpack.ValueLengthVarintError:
		return SPDY_HPACK_VALUE_LENGTH_VARINT_ERROR
	case hpack.NameTooLong:
		return SPDY_HPACK_NAME_TOO_LONG
	case hpack.ValueTooLong:
		return SPDY_HPACK_VALUE_TOO_LONG
	case hpack.NameHuffmanError:
		return SPDY_HPACK_NAME_HUFFMAN_ERROR
	case hpack.ValueHuffmanError:
		return SPDY_HPACK_VALUE_HUFFMAN_ERROR
	case hpack.MissingDynamicTableSizeUpdate:
		return SPDY_HPACK_MISSING_DYNAMIC_TABLE_SIZE_UPDATE
	case hpack.InvalidIndex:
		return SPDY_HPACK_INVALID_INDEX
	case hpack.InvalidNameIndex:
		return SPDY_HPACK_INVALID_NAME_INDEX
	case hpack.DynamicTableSizeUpdateNotAllowed:
		return SPDY_HPACK_DYNAMIC_TABLE_SIZE_UPDATE_NOT_ALLOWED
	case hpack.InitialDynamicTableSizeUpdateIsAboveLowWaterMark:
		return SPDY_HPACK_INITIAL_DYNAMIC_TABLE_SIZE_UPDATE_IS_ABOVE_LOW_WATER_MARK
	case hpack.DynamicTableSizeUpdateIsAboveAcknowledgedSetting:
		return SPDY_HPACK_DYNAMIC_TABLE_SIZE_UPDATE_IS_ABOVE_ACKNOWLEDGED_SETTING
	case hpack.TruncatedBlock:
		return SPDY_HPACK_TRUNCATED_BLOCK
	case hpack.FragmentTooLong:
		return SPDY_HPACK_FRAGMENT_TOO_LONG
	case hpack.CompressedHeaderSizeExceedsLimit:
		return SPDY_HPACK_COMPRESSED_HEADER_SIZE_EXCEEDS_LIMIT
	}
	return SPDY_DECOMPRESS_FAILURE
}

func (spdyFramerError SpdyFramerError) Error() string {
	switch spdyFramerError {
	case SPDY_NO_ERROR:
		return "NO_ERROR"
	case SPDY_INVALID_STREAM_ID:
		return "INVALID_STREAM_ID"
	case SPDY_INVALID_CONTROL_FRAME:
		return "INVALID_CONTROL_FRAME"
	case SPDY_CONTROL_PAYLOAD_TOO_LARGE:
		return "CONTROL_PAYLOAD_TOO_LARGE"
	case SPDY_DECOMPRESS_FAILURE:
		return "DECOMPRESS_FAILURE"
	case SPDY_INVALID_PADDING:
		return "INVALID_PADDING"
	case SPDY_INVALID_DATA_FRAME_FLAGS:
		return "INVALID_DATA_FRAME_FLAGS"
	case SPDY_UNEXPECTED_FRAME:
		return "UNEXPECTED_FRAME"
	case SPDY_INTERNAL_FRAMER_ERROR:
		return "INTERNAL_FRAMER_ERROR"
	case SPDY_INVALID_CONTROL_FRAME_SIZE:
		return "INVALID_CONTROL_FRAME_SIZE"
	case SPDY_OVERSIZED_PAYLOAD:
		return "OVERSIZED_PAYLOAD"
	case SPDY_HPACK_INDEX_VARINT_ERROR:
		return "HPACK_INDEX_VARINT_ERROR"
	case SPDY_HPACK_NAME_LENGTH_VARINT_ERROR:
		return "HPACK_NAME_LENGTH_VARINT_ERROR"
	case SPDY_HPACK_VALUE_LENGTH_VARINT_ERROR:
		return "HPACK_VALUE_LENGTH_VARINT_ERROR"
	case SPDY_HPACK_NAME_TOO_LONG:
		return "HPACK_NAME_TOO_LONG"
	case SPDY_HPACK_VALUE_TOO_LONG:
		return "HPACK_VALUE_TOO_LONG"
	case SPDY_HPACK_NAME_HUFFMAN_ERROR:
		return "HPACK_NAME_HUFFMAN_ERROR"
	case SPDY_HPACK_VALUE_HUFFMAN_ERROR:
		return "HPACK_VALUE_HUFFMAN_ERROR"
	case SPDY_HPACK_MISSING_DYNAMIC_TABLE_SIZE_UPDATE:
		return "HPACK_MISSING_DYNAMIC_TABLE_SIZE_UPDATE"
	case SPDY_HPACK_INVALID_INDEX:
		return "HPACK_INVALID_INDEX"
	case SPDY_HPACK_INVALID_NAME_INDEX:
		return "HPACK_INVALID_NAME_INDEX"
	case SPDY_HPACK_DYNAMIC_TABLE_SIZE_UPDATE_NOT_ALLOWED:
		return "HPACK_DYNAMIC_TABLE_SIZE_UPDATE_NOT_ALLOWED"
	case SPDY_HPACK_INITIAL_DYNAMIC_TABLE_SIZE_UPDATE_IS_ABOVE_LOW_WATER_MARK:
		return "HPACK_INITIAL_DYNAMIC_TABLE_SIZE_UPDATE_IS_ABOVE_LOW_WATER_MARK"
	case SPDY_HPACK_DYNAMIC_TABLE_SIZE_UPDATE_IS_ABOVE_ACKNOWLEDGED_SETTING:
		return "HPACK_DYNAMIC_TABLE_SIZE_UPDATE_IS_ABOVE_ACKNOWLEDGED_SETTING"
	case SPDY_HPACK_TRUNCATED_BLOCK:
		return "HPACK_TRUNCATED_BLOCK"
	case SPDY_HPACK_FRAGMENT_TOO_LONG:
		return "HPACK_FRAGMENT_TOO_LONG"
	case SPDY_HPACK_COMPRESSED_HEADER_SIZE_EXCEEDS_LIMIT:
		return "HPACK_COMPRESSED_HEADER_SIZE_EXCEEDS_LIMIT"
	case SPDY_STOP_PROCESSING:
		return "STOP_PROCESSING"
	case LAST_ERROR:
		return "UNKNOWN_ERROR"
	}
	return "UNKNOWN_ERROR"
}

type DecoderAdapter struct {
	frameHeader           decoder.FrameHeader
	hpackFirstFrameHeader decoder.FrameHeader
	hasPadLength          bool
	altSvcOrigin          []byte
	altSvcValue           []byte
	prioritizedStreamID   uint32
	priorityFieldValue    []byte

	noOpListener      decoder.NoOpListener
	visitor           FramerVisitor
	extension         ExtensionVisitor
	hpackDecoder      *hpack.HpackDecoderAdapter
	frameDecoder      *decoder.FrameDecoder
	expectedFrameType decoder.FrameType
	spdyState         SpdyState
	spdyFramerError   SpdyFramerError
	maxFrameSize      int

	decodedFrameHeader          bool
	hasFrameHeader              bool
	onHpackFragmentCalled       bool
	latchedProbableHTTPResponse bool
	hasExpectedFrameType        bool
	handlingExtensionPayload    bool
}

func NewDecoderAdapter() *DecoderAdapter {
	d := new(DecoderAdapter)
	d.hpackDecoder = hpack.NewHpackDecoderAdapter()
	d.frameDecoder = decoder.NewFrameDecoder(d)
	d.spdyState = SPDY_READY_FOR_FRAME
	d.maxFrameSize = http2DefaultFramePayloadLimit
	// CorruptFrameHeader and the header bookkeeping used only by DCHECKs
	// have no effect in the release build.
	return d
}

func (d *DecoderAdapter) SetVisitor(visitor FramerVisitor)             { d.visitor = visitor }
func (d *DecoderAdapter) SetExtensionVisitor(visitor ExtensionVisitor) { d.extension = visitor }
func (d *DecoderAdapter) HpackDecoder() *hpack.HpackDecoderAdapter     { return d.hpackDecoder }

func (d *DecoderAdapter) ProcessInput(data []byte) int {
	totalProcessed := 0
	for len(data) > 0 && d.spdyState != SPDY_ERROR {
		processed := d.processInputFrame(data)
		data = data[processed:]
		totalProcessed += processed
		if processed == 0 {
			break
		}
	}
	return totalProcessed
}

func (d *DecoderAdapter) State() SpdyState                 { return d.spdyState }
func (d *DecoderAdapter) SpdyFramerError() SpdyFramerError { return d.spdyFramerError }
func (d *DecoderAdapter) ProbableHTTPResponse() bool       { return d.latchedProbableHTTPResponse }

func (d *DecoderAdapter) StopProcessing() {
	d.setSpdyErrorAndNotify(SPDY_STOP_PROCESSING, "Ignoring further events on this connection.")
}

func (d *DecoderAdapter) SetMaxFrameSize(maxFrameSize int) {
	d.maxFrameSize = maxFrameSize
	d.frameDecoder.SetMaximumPayloadSize(maxFrameSize)
}

func (d *DecoderAdapter) OnFrameHeader(header decoder.FrameHeader) bool {
	d.decodedFrameHeader = true
	if !d.latchedProbableHTTPResponse {
		d.latchedProbableHTTPResponse = header.IsProbableHTTPResponse()
	}
	rawFrameType := header.Type
	d.visitor.OnCommonHeader(header.StreamID, int(header.PayloadLength), rawFrameType, header.Flags)
	if d.hasExpectedFrameType && header.Type != d.expectedFrameType {
		d.setSpdyErrorAndNotify(SPDY_UNEXPECTED_FRAME, "")
		return false
	}

	if !header.Type.Supported() {
		if d.extension != nil {
			return true
		}
		validStream := d.visitor.OnUnknownFrame(header.StreamID, rawFrameType)
		if !validStream {
			d.setSpdyErrorAndNotify(SPDY_INVALID_CONTROL_FRAME, "")
			return false
		}
		return true
	}

	frameType := toSpdyFrameType(header.Type)
	if !IsValidHTTP2FrameStreamID(header.StreamID, frameType) {
		d.setSpdyErrorAndNotify(SPDY_INVALID_STREAM_ID, "")
		return false
	}
	if d.hasExpectedFrameType && header.Type != d.expectedFrameType {
		d.setSpdyErrorAndNotify(SPDY_UNEXPECTED_FRAME, "")
		return false
	}
	if !d.hasExpectedFrameType && header.Type == decoder.Continuation {
		d.setSpdyErrorAndNotify(SPDY_UNEXPECTED_FRAME, "")
		return false
	}
	if header.Type == decoder.Data {
		validFlags := decoder.FlagPadded | decoder.FlagEndStream
		if header.HasAnyFlags(^validFlags) {
			d.setSpdyErrorAndNotify(SPDY_INVALID_DATA_FRAME_FLAGS, "")
			return false
		}
	}
	return true
}

func (d *DecoderAdapter) OnDataStart(header decoder.FrameHeader) {
	if d.isOkToStartFrame(header) && d.hasRequiredFrameStreamID(header) {
		d.frameHeader = header
		d.hasFrameHeader = true
		d.visitor.OnDataFrameHeader(header.StreamID, int(header.PayloadLength), header.IsEndStream())
	}
}

func (d *DecoderAdapter) OnDataPayload(data []byte) {
	d.visitor.OnStreamFrameData(d.frameHeader.StreamID, data)
}

func (d *DecoderAdapter) OnDataEnd() {
	if d.frameHeader.IsEndStream() {
		d.visitor.OnStreamEnd(d.frameHeader.StreamID)
	}
	d.hasPadLength = false
}

func (d *DecoderAdapter) OnHeadersStart(header decoder.FrameHeader) {
	if d.isOkToStartFrame(header) && d.hasRequiredFrameStreamID(header) {
		d.frameHeader = header
		d.hasFrameHeader = true
		if header.HasPriority() {
			return
		}
		d.visitor.OnHeaders(header.StreamID, int(header.PayloadLength), notHasPriorityFields,
			0, 0, false, header.IsEndStream(), header.IsEndHeaders())
		d.commonStartHpackBlock()
	}
}

func (d *DecoderAdapter) OnHeadersPriority(priority decoder.PriorityFields) {
	if d.visitor == nil {
		return
	}
	d.visitor.OnHeaders(d.frameHeader.StreamID, int(d.frameHeader.PayloadLength), hasPriorityFields,
		int(priority.Weight), priority.StreamDependency, priority.IsExclusive,
		d.frameHeader.IsEndStream(), d.frameHeader.IsEndHeaders())
	d.commonStartHpackBlock()
}

func (d *DecoderAdapter) OnHpackFragment(data []byte) {
	d.onHpackFragmentCalled = true
	decoder := d.HpackDecoder()
	if !decoder.HandleControlFrameHeadersData(data) {
		d.setSpdyErrorAndNotify(hpackDecodingErrorToSpdyFramerError(decoder.ErrorCode()), "")
		return
	}
}

func (d *DecoderAdapter) OnHeadersEnd() {
	d.commonHpackFragmentEnd()
	d.hasPadLength = false
}

func (d *DecoderAdapter) OnPriorityFrame(header decoder.FrameHeader, priority decoder.PriorityFields) {
	if d.isOkToStartFrame(header) && d.hasRequiredFrameStreamID(header) {
		d.visitor.OnPriority(header.StreamID, priority.StreamDependency, int(priority.Weight), priority.IsExclusive)
	}
}

func (d *DecoderAdapter) OnContinuationStart(header decoder.FrameHeader) {
	if d.isOkToStartFrame(header) && d.hasRequiredFrameStreamID(header) {
		if header.StreamID != d.hpackFirstFrameHeader.StreamID {
			d.setSpdyErrorAndNotify(SPDY_UNEXPECTED_FRAME, "")
			return
		}
		d.frameHeader = header
		d.hasFrameHeader = true
		d.visitor.OnContinuation(header.StreamID, int(header.PayloadLength), header.IsEndHeaders())
	}
}

func (d *DecoderAdapter) OnContinuationEnd() { d.commonHpackFragmentEnd() }

func (d *DecoderAdapter) OnPadLength(trailingLength int) {
	d.hasPadLength = true
	if d.frameHeader.Type == decoder.Data {
		d.visitor.OnStreamPadLength(d.streamID(), trailingLength)
	}
}

func (d *DecoderAdapter) OnPadding(data []byte) {
	if d.frameHeader.Type == decoder.Data {
		d.visitor.OnStreamPadding(d.streamID(), len(data))
	} else {
		d.maybeAnnounceEmptyFirstHpackFragment()
	}
}

func (d *DecoderAdapter) OnRstStream(header decoder.FrameHeader, http2ErrorCode decoder.ErrorCode) {
	if d.isOkToStartFrame(header) && d.hasRequiredFrameStreamID(header) {
		errorCode := ParseErrorCode(http2ErrorCode)
		d.visitor.OnRstStream(header.StreamID, errorCode)
	}
}

func (d *DecoderAdapter) OnSettingsStart(header decoder.FrameHeader) {
	if d.isOkToStartFrame(header) && d.hasRequiredFrameStreamIDZero(header) {
		d.frameHeader = header
		d.hasFrameHeader = true
		d.visitor.OnSettings()
	}
}

func (d *DecoderAdapter) OnSetting(settingFields decoder.SettingFields) {
	parameter := settingFields.Parameter
	d.visitor.OnSetting(parameter, settingFields.Value)
	var knownID knownSettingsID
	if d.extension != nil && !parseSettingsID(parameter, &knownID) {
		d.extension.OnSetting(parameter, settingFields.Value)
	}
}

func (d *DecoderAdapter) OnSettingsEnd() { d.visitor.OnSettingsEnd() }

func (d *DecoderAdapter) OnSettingsAck(header decoder.FrameHeader) {
	if d.isOkToStartFrame(header) && d.hasRequiredFrameStreamIDZero(header) {
		d.visitor.OnSettingsAck()
	}
}

func (d *DecoderAdapter) OnPushPromiseStart(header decoder.FrameHeader, promise decoder.PushPromiseFields, _ int) {
	if d.isOkToStartFrame(header) && d.hasRequiredFrameStreamID(header) {
		if promise.PromisedStreamID == 0 {
			d.setSpdyErrorAndNotify(SPDY_INVALID_CONTROL_FRAME, "")
			return
		}
		d.frameHeader = header
		d.hasFrameHeader = true
		d.visitor.OnPushPromise(header.StreamID, promise.PromisedStreamID, header.IsEndHeaders())
		d.commonStartHpackBlock()
	}
}

func (d *DecoderAdapter) OnPushPromiseEnd() {
	d.commonHpackFragmentEnd()
	d.hasPadLength = false
}

func (d *DecoderAdapter) OnPing(header decoder.FrameHeader, ping decoder.PingFields) {
	if d.isOkToStartFrame(header) && d.hasRequiredFrameStreamIDZero(header) {
		d.visitor.OnPing(toSpdyPingID(ping), false)
	}
}

func (d *DecoderAdapter) OnPingAck(header decoder.FrameHeader, ping decoder.PingFields) {
	if d.isOkToStartFrame(header) && d.hasRequiredFrameStreamIDZero(header) {
		d.visitor.OnPing(toSpdyPingID(ping), true)
	}
}

func (d *DecoderAdapter) OnGoAwayStart(header decoder.FrameHeader, goAway decoder.GoAwayFields) {
	if d.isOkToStartFrame(header) && d.hasRequiredFrameStreamIDZero(header) {
		d.frameHeader = header
		d.hasFrameHeader = true
		errorCode := ParseErrorCode(goAway.ErrorCode)
		d.visitor.OnGoAway(goAway.LastStreamID, errorCode)
	}
}

func (d *DecoderAdapter) OnGoAwayOpaqueData(data []byte) { d.visitor.OnGoAwayFrameData(data) }
func (d *DecoderAdapter) OnGoAwayEnd()                   { d.visitor.OnGoAwayFrameData(nil) }

func (d *DecoderAdapter) OnWindowUpdate(header decoder.FrameHeader, increment uint32) {
	if d.isOkToStartFrame(header) {
		d.visitor.OnWindowUpdate(header.StreamID, int(increment))
	}
}

func (d *DecoderAdapter) OnAltSvcStart(header decoder.FrameHeader, _, _ int) {
	if !d.isOkToStartFrame(header) {
		return
	}
	d.frameHeader = header
	d.hasFrameHeader = true
	d.altSvcOrigin = d.altSvcOrigin[:0]
	d.altSvcValue = d.altSvcValue[:0]
}

func (d *DecoderAdapter) OnAltSvcOriginData(data []byte) {
	d.altSvcOrigin = append(d.altSvcOrigin, data...)
}

func (d *DecoderAdapter) OnAltSvcValueData(data []byte) {
	d.altSvcValue = append(d.altSvcValue, data...)
}

func (d *DecoderAdapter) OnAltSvcEnd() {
	var altSvcVector []AlternativeService
	if !ParseAltSvcHeaderFieldValue(string(d.altSvcValue), &altSvcVector) {
		d.setSpdyErrorAndNotify(SPDY_INVALID_CONTROL_FRAME, "")
		return
	}
	d.visitor.OnAltSvc(d.frameHeader.StreamID, string(d.altSvcOrigin), altSvcVector)
	d.altSvcOrigin = nil
	d.altSvcValue = nil
}

func (d *DecoderAdapter) OnPriorityUpdateStart(header decoder.FrameHeader, priorityUpdate decoder.PriorityUpdateFields) {
	if d.isOkToStartFrame(header) && d.hasRequiredFrameStreamIDZero(header) && d.hasRequiredStreamID(priorityUpdate.PrioritizedStreamID) {
		d.frameHeader = header
		d.hasFrameHeader = true
		d.prioritizedStreamID = priorityUpdate.PrioritizedStreamID
	}
}

func (d *DecoderAdapter) OnPriorityUpdatePayload(data []byte) {
	d.priorityFieldValue = append(d.priorityFieldValue, data...)
}

func (d *DecoderAdapter) OnPriorityUpdateEnd() {
	d.visitor.OnPriorityUpdate(d.prioritizedStreamID, string(d.priorityFieldValue))
	d.priorityFieldValue = d.priorityFieldValue[:0]
}

func (d *DecoderAdapter) OnUnknownStart(header decoder.FrameHeader) {
	if d.isOkToStartFrame(header) {
		d.frameHeader = header
		d.hasFrameHeader = true
		if d.extension != nil {
			d.handlingExtensionPayload = d.extension.OnFrameHeader(header.StreamID, int(header.PayloadLength), header.Type, header.Flags)
		}
		d.visitor.OnUnknownFrameStart(header.StreamID, int(header.PayloadLength), header.Type, header.Flags)
	}
}

func (d *DecoderAdapter) OnUnknownPayload(data []byte) {
	if d.handlingExtensionPayload {
		d.extension.OnFramePayload(data)
	}
	d.visitor.OnUnknownFramePayload(d.frameHeader.StreamID, data)
}

func (d *DecoderAdapter) OnUnknownEnd() { d.handlingExtensionPayload = false }

func (d *DecoderAdapter) OnPaddingTooLong(header decoder.FrameHeader, _ int) {
	if header.Type == decoder.Data {
		if header.PayloadLength == 0 {
			d.setSpdyErrorAndNotify(SPDY_INVALID_DATA_FRAME_FLAGS, "")
			return
		}
		d.visitor.OnStreamPadding(header.StreamID, 1)
	}
	d.setSpdyErrorAndNotify(SPDY_INVALID_PADDING, "")
}

func (d *DecoderAdapter) OnFrameSizeError(header decoder.FrameHeader) {
	if int(header.PayloadLength) > d.maxFrameSize {
		if header.Type == decoder.Data {
			d.setSpdyErrorAndNotify(SPDY_OVERSIZED_PAYLOAD, "")
		} else {
			d.setSpdyErrorAndNotify(SPDY_CONTROL_PAYLOAD_TOO_LARGE, "")
		}
		return
	}
	switch header.Type {
	case decoder.GoAway, decoder.AltSvc:
		d.setSpdyErrorAndNotify(SPDY_INVALID_CONTROL_FRAME, "")
	default:
		d.setSpdyErrorAndNotify(SPDY_INVALID_CONTROL_FRAME_SIZE, "")
	}
}

func (d *DecoderAdapter) processInputFrame(data []byte) int {
	db := decoder.New(data)
	status := d.frameDecoder.DecodeFrame(&db)
	if d.spdyState != SPDY_ERROR {
		d.determineSpdyState(status)
	} else {
		if d.spdyFramerError == SPDY_INVALID_PADDING && d.hasFrameHeader &&
			d.frameType() != decoder.Data {
			total := d.remainingTotalPayload()
			if total <= int(d.frameHeader.PayloadLength) {
				avail := db.MinLengthRemaining(total)
				db.AdvanceCursor(avail)
			}
		}
	}
	return db.Offset()
}

func (d *DecoderAdapter) determineSpdyState(status decoder.DecodeStatus) {
	switch status {
	case decoder.DecodeDone:
		d.resetBetweenFrames()
	case decoder.DecodeInProgress:
		if d.decodedFrameHeader {
			if d.isDiscardingPayload() {
				d.setSpdyState(SPDY_IGNORE_REMAINING_PAYLOAD)
			} else if d.hasFrameHeader && d.frameType() == decoder.Data {
				if d.isReadingPaddingLength() {
					d.setSpdyState(SPDY_READ_DATA_FRAME_PADDING_LENGTH)
				} else if d.isSkippingPadding() {
					d.setSpdyState(SPDY_CONSUME_PADDING)
				} else {
					d.setSpdyState(SPDY_FORWARD_STREAM_FRAME)
				}
			} else {
				d.setSpdyState(SPDY_CONTROL_FRAME_PAYLOAD)
			}
		} else {
			d.setSpdyState(SPDY_READING_COMMON_HEADER)
		}
	case decoder.DecodeError:
		if d.isDiscardingPayload() {
			if d.remainingTotalPayload() == 0 {
				tmp := decoder.New(nil)
				decodeStatus := d.frameDecoder.DecodeFrame(&tmp)
				if decodeStatus != decoder.DecodeDone {
					d.setSpdyErrorAndNotify(SPDY_INTERNAL_FRAMER_ERROR, "")
				} else if d.spdyFramerError == SPDY_NO_ERROR {
					d.resetBetweenFrames()
				}
			} else {
				d.setSpdyState(SPDY_IGNORE_REMAINING_PAYLOAD)
			}
		} else {
			d.setSpdyErrorAndNotify(SPDY_INVALID_CONTROL_FRAME, "")
		}
	}
}

func (d *DecoderAdapter) resetBetweenFrames() {
	d.decodedFrameHeader = false
	d.hasFrameHeader = false
	d.setSpdyState(SPDY_READY_FOR_FRAME)
}

func (d *DecoderAdapter) setSpdyState(v SpdyState) { d.spdyState = v }

func (d *DecoderAdapter) setSpdyErrorAndNotify(err SpdyFramerError, detailedError string) {
	if d.HasError() {
		return
	}
	d.spdyFramerError = err
	d.setSpdyState(SPDY_ERROR)
	d.frameDecoder.SetListener(d.noOpListener)
	d.visitor.OnError(err, detailedError)
}

func (d *DecoderAdapter) HasError() bool {
	if d.spdyState == SPDY_ERROR {
		return true
	} else {
		return false
	}
}

func (d *DecoderAdapter) streamID() uint32             { return d.frameHeader.StreamID }
func (d *DecoderAdapter) frameType() decoder.FrameType { return d.frameHeader.Type }

func (d *DecoderAdapter) remainingTotalPayload() int {
	remaining := d.frameDecoder.RemainingPayload()
	if isPaddable(d.frameType()) && d.frameHeader.IsPadded() {
		remaining += d.frameDecoder.RemainingPadding()
	}
	return remaining
}

func (d *DecoderAdapter) isReadingPaddingLength() bool {
	return d.frameHeader.IsPadded() && !d.hasPadLength
}

func (d *DecoderAdapter) isSkippingPadding() bool {
	return d.frameHeader.IsPadded() && d.hasPadLength &&
		d.frameDecoder.RemainingPayload() == 0 && d.frameDecoder.RemainingPadding() > 0
}

func (d *DecoderAdapter) isDiscardingPayload() bool {
	return d.decodedFrameHeader && d.frameDecoder.IsDiscardingPayload()
}

func (d *DecoderAdapter) isOkToStartFrame(header decoder.FrameHeader) bool {
	if d.HasError() {
		return false
	}
	if d.hasExpectedFrameType && header.Type != d.expectedFrameType {
		d.setSpdyErrorAndNotify(SPDY_UNEXPECTED_FRAME, "")
		return false
	}
	return true
}

func (d *DecoderAdapter) hasRequiredStreamID(streamID uint32) bool {
	if d.HasError() {
		return false
	}
	if streamID != 0 {
		return true
	}
	d.setSpdyErrorAndNotify(SPDY_INVALID_STREAM_ID, "")
	return false
}

func (d *DecoderAdapter) hasRequiredFrameStreamID(header decoder.FrameHeader) bool {
	return d.hasRequiredStreamID(header.StreamID)
}

func (d *DecoderAdapter) hasRequiredStreamIDZero(streamID uint32) bool {
	if d.HasError() {
		return false
	}
	if streamID == 0 {
		return true
	}
	d.setSpdyErrorAndNotify(SPDY_INVALID_STREAM_ID, "")
	return false
}

func (d *DecoderAdapter) hasRequiredFrameStreamIDZero(header decoder.FrameHeader) bool {
	return d.hasRequiredStreamIDZero(header.StreamID)
}

func (d *DecoderAdapter) commonStartHpackBlock() {
	if !d.frameHeader.IsEndHeaders() {
		d.hpackFirstFrameHeader = d.frameHeader
	}
	d.onHpackFragmentCalled = false
	handler := d.visitor.OnHeaderFrameStart(d.streamID())
	if handler == nil {
		d.setSpdyErrorAndNotify(SPDY_INTERNAL_FRAMER_ERROR, "")
		return
	}
	d.HpackDecoder().HandleControlFrameHeadersStart(handler)
}

func (d *DecoderAdapter) maybeAnnounceEmptyFirstHpackFragment() {
	if !d.onHpackFragmentCalled {
		d.OnHpackFragment(nil)
	}
}

func (d *DecoderAdapter) commonHpackFragmentEnd() {
	if d.HasError() {
		return
	}
	d.maybeAnnounceEmptyFirstHpackFragment()
	if d.frameHeader.IsEndHeaders() {
		d.hasExpectedFrameType = false
		hpackDecoder := d.HpackDecoder()
		if hpackDecoder.HandleControlFrameHeadersComplete() {
			d.visitor.OnHeaderFrameEnd(d.streamID())
		} else {
			d.setSpdyErrorAndNotify(hpackDecodingErrorToSpdyFramerError(hpackDecoder.ErrorCode()), "")
			return
		}
		first := d.frameHeader
		if d.frameType() == decoder.Continuation {
			first = d.hpackFirstFrameHeader
		}
		if first.Type == decoder.Headers && first.IsEndStream() {
			d.visitor.OnStreamEnd(first.StreamID)
		}
	} else {
		d.hasExpectedFrameType = true
		d.expectedFrameType = decoder.Continuation
	}
}

type FramerVisitor interface {
	OnError(err SpdyFramerError, detail string)
	OnCommonHeader(id uint32, n int, kind decoder.FrameType, flags byte)
	OnDataFrameHeader(id uint32, n int, fin bool)
	OnStreamFrameData(id uint32, data []byte)
	OnStreamEnd(id uint32)
	OnStreamPadLength(id uint32, n int)
	OnStreamPadding(id uint32, n int)
	OnHeaderFrameStart(id uint32) hpack.HeadersHandler
	OnHeaderFrameEnd(id uint32)
	OnRstStream(id uint32, code decoder.ErrorCode)
	OnSettings()
	OnSetting(sid decoder.SettingsParameter, value uint32)
	OnSettingsAck()
	OnSettingsEnd()
	OnPing(ping uint64, ack bool)
	OnGoAway(id uint32, code decoder.ErrorCode)
	OnHeaders(id uint32, n int, pri bool, weight int, parent uint32, exc bool, fin bool, end bool)
	OnWindowUpdate(id uint32, delta int)
	OnGoAwayFrameData(data []byte) bool
	OnPushPromise(id uint32, pid uint32, end bool)
	OnContinuation(id uint32, n int, end bool)
	OnAltSvc(id uint32, origin string, services []AlternativeService)
	OnPriority(id uint32, parent uint32, weight int, exc bool)
	OnPriorityUpdate(id uint32, text string)
	OnUnknownFrame(id uint32, kind decoder.FrameType) bool
	OnUnknownFrameStart(id uint32, n int, kind decoder.FrameType, flags byte)
	OnUnknownFramePayload(id uint32, payload []byte)
}

type ExtensionVisitor interface {
	OnSetting(id decoder.SettingsParameter, value uint32)
	OnFrameHeader(id uint32, n int, kind decoder.FrameType, flags byte) bool
	OnFramePayload(data []byte)
}

// Go interfaces do not inherit default virtual methods. SpdyNoOpVisitor
// embeds exactly the FramerVisitor defaults it does not override.
type framerVisitorDefaults struct{}

func (framerVisitorDefaults) OnCommonHeader(uint32, int, decoder.FrameType, byte) {}
func (framerVisitorDefaults) OnStreamPadLength(uint32, int)                       {}
func (framerVisitorDefaults) OnSettings()                                         {}
func (framerVisitorDefaults) OnGoAwayFrameData([]byte) bool                       { return true }
