// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/http_decoder.cc in NaiveProxy v154.0.8037.49-5.

// Package http processes HTTP/3 frames, settings and control streams.
package http

import (
	"strconv"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	http2 "github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

const payloadLengthLimit = 1024 * 1024

type decoderState uint8

const (
	readingFrameLength decoderState = iota
	readingFrameType
	bufferOrParsePayload
	readingFramePayload
	finishParsing
	parsingNoLongerPossible
	stateError
)

type Decoder struct {
	visitor                    Visitor
	allowWebTransportStream    bool
	state                      decoderState
	currentFrameType           FrameType
	currentLengthFieldLength   uint64
	remainingLengthFieldLength uint64
	currentFrameLength         uint64
	remainingFrameLength       uint64
	currentTypeFieldLength     uint64
	remainingTypeFieldLength   uint64
	err                        ErrorCode
	errorDetail                string
	buffer                     []byte
	lengthBuffer               [8]byte
	typeBuffer                 [8]byte
	enableOriginFrame          bool
	decodedFrameTypes          []FrameType
}

func NewDecoder(visitor Visitor) *Decoder {
	return &Decoder{
		visitor:           visitor,
		state:             readingFrameType,
		enableOriginFrame: true, // enable_h3_origin_frame
	}
}

func DecodeSettings(data []byte, frame SettingsFrame) bool {
	reader := common.NewDataReader(data)
	var frameType uint64
	if !reader.ReadVarInt62(&frameType) {
		return false
	}
	if frameType != uint64(Settings) {
		return false
	}
	var frameContents []byte
	if !reader.ReadStringPieceVarInt62(&frameContents) {
		return false
	}
	frameReader := common.NewDataReader(frameContents)
	for !frameReader.IsDoneReading() {
		var id uint64
		if !frameReader.ReadVarInt62(&id) {
			return false
		}
		var content uint64
		if !frameReader.ReadVarInt62(&content) {
			return false
		}
		if _, duplicate := frame[id]; duplicate {
			return false
		}
		frame[id] = content
	}
	return true
}

func (d *Decoder) ErrorCode() ErrorCode             { return d.err }
func (d *Decoder) ErrorDetail() string              { return d.errorDetail }
func (d *Decoder) AtFrameBoundary() bool            { return d.state == readingFrameType }
func (d *Decoder) EnableWebTransportStreamParsing() { d.allowWebTransportStream = true }
func (d *Decoder) DecodedFrameTypes() []FrameType   { return d.decodedFrameTypes }

func (d *Decoder) ProcessInput(data []byte) int {
	reader := common.NewDataReader(data)
	continueProcessing := true
	for continueProcessing && (reader.BytesRemaining() != 0 ||
		d.state == bufferOrParsePayload || d.state == finishParsing) {
		switch d.state {
		case readingFrameType:
			continueProcessing = d.readFrameType(&reader)
		case readingFrameLength:
			continueProcessing = d.readFrameLength(&reader)
		case bufferOrParsePayload:
			continueProcessing = d.bufferOrParsePayload(&reader)
		case readingFramePayload:
			continueProcessing = d.readFramePayload(&reader)
		case finishParsing:
			continueProcessing = d.finishParsing()
		case parsingNoLongerPossible:
			continueProcessing = false
			d.raiseError(InternalError, "HttpDecoder called after an indefinite-length frame has been received")
		case stateError:
			// Callers must stop after OnError. Never spin on unconsumed input.
			continueProcessing = false
		}
	}
	return len(data) - reader.BytesRemaining()
}

func (d *Decoder) readFrameType(reader *common.DataReader) bool {
	if d.currentTypeFieldLength == 0 {
		d.currentTypeFieldLength = uint64(reader.PeekVarInt62Length())
		if d.currentTypeFieldLength > uint64(reader.BytesRemaining()) {
			d.remainingTypeFieldLength = d.currentTypeFieldLength
			d.bufferFrameType(reader)
			return true
		}
		reader.ReadVarInt62((*uint64)(&d.currentFrameType))
	} else {
		d.bufferFrameType(reader)
		if d.remainingTypeFieldLength != 0 {
			return true
		}
		typeReader := common.NewDataReader(d.typeBuffer[:d.currentTypeFieldLength])
		typeReader.ReadVarInt62((*uint64)(&d.currentFrameType))
	}
	if len(d.decodedFrameTypes) < 10 {
		d.decodedFrameTypes = append(d.decodedFrameTypes, d.currentFrameType)
	}
	if d.currentFrameType == FrameType(http2.Priority) ||
		d.currentFrameType == FrameType(http2.Ping) ||
		d.currentFrameType == FrameType(http2.WindowUpdate) ||
		d.currentFrameType == FrameType(http2.Continuation) {
		d.raiseError(HTTPReceiveSpdyFrame, "HTTP/2 frame received in a HTTP/3 connection: "+strconv.FormatUint(uint64(d.currentFrameType), 10))
		return false
	}
	if d.currentFrameType == CancelPush {
		d.raiseError(HTTPFrameError, "CANCEL_PUSH frame received.")
		return false
	}
	if d.currentFrameType == PushPromise {
		d.raiseError(HTTPFrameError, "PUSH_PROMISE frame received.")
		return false
	}
	d.state = readingFrameLength
	return true
}

func (d *Decoder) readFrameLength(reader *common.DataReader) bool {
	if d.currentLengthFieldLength == 0 {
		d.currentLengthFieldLength = uint64(reader.PeekVarInt62Length())
		if d.currentLengthFieldLength > uint64(reader.BytesRemaining()) {
			d.remainingLengthFieldLength = d.currentLengthFieldLength
			d.bufferFrameLength(reader)
			return true
		}
		reader.ReadVarInt62(&d.currentFrameLength)
	} else {
		d.bufferFrameLength(reader)
		if d.remainingLengthFieldLength != 0 {
			return true
		}
		lengthReader := common.NewDataReader(d.lengthBuffer[:d.currentLengthFieldLength])
		lengthReader.ReadVarInt62(&d.currentFrameLength)
	}
	if d.allowWebTransportStream && d.currentFrameType == WebTransportStream {
		d.visitor.OnWebTransportStreamFrameType(
			d.currentLengthFieldLength+d.currentTypeFieldLength, d.currentFrameLength)
		d.state = parsingNoLongerPossible
		return false
	}
	if d.isFrameBuffered() && d.currentFrameLength > maxFrameLength(d.currentFrameType) {
		d.raiseError(HTTPFrameTooLarge, "Frame is too large.")
		return false
	}
	continueProcessing := true
	headerLength := d.currentLengthFieldLength + d.currentTypeFieldLength
	switch d.currentFrameType {
	case Data:
		continueProcessing = d.visitor.OnDataFrameStart(headerLength, d.currentFrameLength)
	case Headers:
		continueProcessing = d.visitor.OnHeadersFrameStart(headerLength, d.currentFrameLength)
	case CancelPush:
		panic("CANCEL_PUSH passed readFrameType")
	case Settings:
		continueProcessing = d.visitor.OnSettingsFrameStart(headerLength)
	case PushPromise:
		panic("PUSH_PROMISE passed readFrameType")
	case GoAway:
	case MaxPushID:
	case PriorityUpdateRequestStream:
		continueProcessing = d.visitor.OnPriorityUpdateFrameStart(headerLength)
	case AcceptCH:
		continueProcessing = d.visitor.OnAcceptCHFrameStart(headerLength)
	case Metadata:
		continueProcessing = d.visitor.OnMetadataFrameStart(headerLength, d.currentFrameLength)
	default:
		if d.enableOriginFrame && d.currentFrameType == Origin {
			continueProcessing = d.visitor.OnOriginFrameStart(headerLength)
			break
		}
		continueProcessing = d.visitor.OnUnknownFrameStart(d.currentFrameType, headerLength, d.currentFrameLength)
	}
	d.remainingFrameLength = d.currentFrameLength
	if d.isFrameBuffered() {
		d.state = bufferOrParsePayload
		return continueProcessing
	}
	if d.remainingFrameLength == 0 {
		d.state = finishParsing
	} else {
		d.state = readingFramePayload
	}
	return continueProcessing
}

func (d *Decoder) isFrameBuffered() bool {
	switch d.currentFrameType {
	case Settings:
		return true
	case GoAway:
		return true
	case MaxPushID:
		return true
	case PriorityUpdateRequestStream:
		return true
	case Origin:
		if d.enableOriginFrame {
			return true
		}
		return false
	case AcceptCH:
		return true
	}
	return false
}

// Clip the QUIC byte count before converting to a native slice length.
func minByteCount(remaining uint64, available int) uint64 {
	if remaining < uint64(available) {
		return remaining
	}
	return uint64(available)
}

// readFrameType rejects push frames and readFrameLength routes buffered
// frames to parseEntirePayload before any streaming callback can run.
func (d *Decoder) readFramePayload(reader *common.DataReader) bool {
	continueProcessing := true
	switch d.currentFrameType {
	case Data:
		bytesToRead := minByteCount(d.remainingFrameLength, reader.BytesRemaining())
		var payload []byte
		reader.ReadStringPiece(&payload, bytesToRead)
		continueProcessing = d.visitor.OnDataFramePayload(payload)
		d.remainingFrameLength -= uint64(len(payload))
	case Headers:
		bytesToRead := minByteCount(d.remainingFrameLength, reader.BytesRemaining())
		var payload []byte
		reader.ReadStringPiece(&payload, bytesToRead)
		continueProcessing = d.visitor.OnHeadersFramePayload(payload)
		d.remainingFrameLength -= uint64(len(payload))
	case CancelPush, Settings, PushPromise, GoAway, MaxPushID, PriorityUpdateRequestStream, AcceptCH:
		panic("non-streaming frame in readFramePayload")
	case Metadata:
		bytesToRead := minByteCount(d.remainingFrameLength, reader.BytesRemaining())
		var payload []byte
		reader.ReadStringPiece(&payload, bytesToRead)
		continueProcessing = d.visitor.OnMetadataFramePayload(payload)
		d.remainingFrameLength -= uint64(len(payload))
	default:
		if d.enableOriginFrame && d.currentFrameType == Origin {
			panic("ORIGIN frame in readFramePayload")
		}
		continueProcessing = d.handleUnknownFramePayload(reader)
	}
	if d.remainingFrameLength == 0 {
		d.state = finishParsing
	}
	return continueProcessing
}

func (d *Decoder) finishParsing() bool {
	continueProcessing := true
	switch d.currentFrameType {
	case Data:
		continueProcessing = d.visitor.OnDataFrameEnd()
	case Headers:
		continueProcessing = d.visitor.OnHeadersFrameEnd()
	case CancelPush, Settings, PushPromise, GoAway, MaxPushID, PriorityUpdateRequestStream, AcceptCH:
		panic("non-streaming frame in finishParsing")
	case Metadata:
		continueProcessing = d.visitor.OnMetadataFrameEnd()
	default:
		if d.enableOriginFrame && d.currentFrameType == Origin {
			panic("ORIGIN frame in finishParsing")
		}
		continueProcessing = d.visitor.OnUnknownFrameEnd()
	}
	d.resetForNextFrame()
	return continueProcessing
}

func (d *Decoder) resetForNextFrame() {
	d.currentLengthFieldLength = 0
	d.currentTypeFieldLength = 0
	d.state = readingFrameType
}

func (d *Decoder) handleUnknownFramePayload(reader *common.DataReader) bool {
	bytesToRead := minByteCount(d.remainingFrameLength, reader.BytesRemaining())
	var payload []byte
	reader.ReadStringPiece(&payload, bytesToRead)
	d.remainingFrameLength -= uint64(len(payload))
	return d.visitor.OnUnknownFramePayload(payload)
}

func (d *Decoder) bufferOrParsePayload(reader *common.DataReader) bool {
	if len(d.buffer) == 0 && uint64(reader.BytesRemaining()) >= d.currentFrameLength {
		d.remainingFrameLength = 0
		currentPayloadReader := common.NewDataReader(reader.PeekRemainingPayload()[:d.currentFrameLength:d.currentFrameLength])
		continueProcessing := d.parseEntirePayload(&currentPayloadReader)
		reader.Seek(int(d.currentFrameLength))
		d.resetForNextFrame()
		return continueProcessing
	}
	bytesToRead := minByteCount(d.remainingFrameLength, reader.BytesRemaining())
	d.buffer = append(d.buffer, reader.PeekRemainingPayload()[:bytesToRead]...)
	reader.Seek(int(bytesToRead))
	d.remainingFrameLength -= bytesToRead
	if d.remainingFrameLength > 0 {
		return false
	}
	bufferReader := common.NewDataReader(d.buffer)
	continueProcessing := d.parseEntirePayload(&bufferReader)
	d.buffer = d.buffer[:0]
	d.resetForNextFrame()
	return continueProcessing
}

func (d *Decoder) parseEntirePayload(reader *common.DataReader) bool {
	switch d.currentFrameType {
	case CancelPush:
		panic("CANCEL_PUSH passed readFrameType")
	case Settings:
		frame := make(SettingsFrame)
		if !d.parseSettingsFrame(reader, frame) {
			return false
		}
		return d.visitor.OnSettingsFrame(frame)
	case GoAway:
		var frame GoAwayFrame
		if !reader.ReadVarInt62(&frame.ID) {
			d.raiseError(HTTPFrameError, "Unable to read GOAWAY ID.")
			return false
		}
		if !reader.IsDoneReading() {
			d.raiseError(HTTPFrameError, "Superfluous data in GOAWAY frame.")
			return false
		}
		return d.visitor.OnGoAwayFrame(frame)
	case MaxPushID:
		var unused uint64
		if !reader.ReadVarInt62(&unused) {
			d.raiseError(HTTPFrameError, "Unable to read MAX_PUSH_ID push_id.")
			return false
		}
		if !reader.IsDoneReading() {
			d.raiseError(HTTPFrameError, "Superfluous data in MAX_PUSH_ID frame.")
			return false
		}
		return d.visitor.OnMaxPushIDFrame()
	case PriorityUpdateRequestStream:
		var frame PriorityUpdateFrame
		if !d.parsePriorityUpdateFrame(reader, &frame) {
			return false
		}
		return d.visitor.OnPriorityUpdateFrame(frame)
	case Origin:
		var frame OriginFrame
		if !d.parseOriginFrame(reader, &frame) {
			return false
		}
		return d.visitor.OnOriginFrame(frame)
	case AcceptCH:
		var frame AcceptCHFrame
		if !d.parseAcceptCHFrame(reader, &frame) {
			return false
		}
		return d.visitor.OnAcceptCHFrame(frame)
	default:
		panic("non-buffered frame in parseEntirePayload")
	}
}

func (d *Decoder) bufferFrameLength(reader *common.DataReader) {
	bytesToRead := minByteCount(d.remainingLengthFieldLength, reader.BytesRemaining())
	offset := d.currentLengthFieldLength - d.remainingLengthFieldLength
	reader.ReadBytes(d.lengthBuffer[offset : offset+bytesToRead])
	d.remainingLengthFieldLength -= bytesToRead
}

func (d *Decoder) bufferFrameType(reader *common.DataReader) {
	bytesToRead := minByteCount(d.remainingTypeFieldLength, reader.BytesRemaining())
	offset := d.currentTypeFieldLength - d.remainingTypeFieldLength
	reader.ReadBytes(d.typeBuffer[offset : offset+bytesToRead])
	d.remainingTypeFieldLength -= bytesToRead
}

func (d *Decoder) raiseError(code ErrorCode, errorDetail string) {
	d.state = stateError
	d.err = code
	d.errorDetail = errorDetail
	d.visitor.OnError(d)
}

func (d *Decoder) parseSettingsFrame(reader *common.DataReader, frame SettingsFrame) bool {
	for !reader.IsDoneReading() {
		var id uint64
		if !reader.ReadVarInt62(&id) {
			d.raiseError(HTTPFrameError, "Unable to read setting identifier.")
			return false
		}
		var content uint64
		if !reader.ReadVarInt62(&content) {
			d.raiseError(HTTPFrameError, "Unable to read setting value.")
			return false
		}
		if _, duplicate := frame[id]; duplicate {
			d.raiseError(HTTPDuplicateSettingIdentifier, "Duplicate setting identifier.")
			return false
		}
		frame[id] = content
	}
	return true
}

func (d *Decoder) parsePriorityUpdateFrame(reader *common.DataReader, frame *PriorityUpdateFrame) bool {
	if !reader.ReadVarInt62(&frame.PrioritizedElementID) {
		d.raiseError(HTTPFrameError, "Unable to read prioritized element id.")
		return false
	}
	priorityFieldValue := reader.ReadRemainingPayload()
	frame.PriorityFieldValue = string(priorityFieldValue)
	return true
}

func (d *Decoder) parseOriginFrame(reader *common.DataReader, frame *OriginFrame) bool {
	for !reader.IsDoneReading() {
		var origin []byte
		if !reader.ReadStringPiece16(&origin) {
			d.raiseError(HTTPFrameError, "Unable to read ORIGIN origin.")
			return false
		}
		frame.Origins = append(frame.Origins, string(origin))
	}
	return true
}

func (d *Decoder) parseAcceptCHFrame(reader *common.DataReader, frame *AcceptCHFrame) bool {
	var origin, value []byte
	for !reader.IsDoneReading() {
		if !reader.ReadStringPieceVarInt62(&origin) {
			d.raiseError(HTTPFrameError, "Unable to read ACCEPT_CH origin.")
			return false
		}
		if !reader.ReadStringPieceVarInt62(&value) {
			d.raiseError(HTTPFrameError, "Unable to read ACCEPT_CH value.")
			return false
		}
		frame.Entries = append(frame.Entries, AcceptCHPair{string(origin), string(value)})
	}
	return true
}

func maxFrameLength(frameType FrameType) uint64 {
	switch frameType {
	case Settings:
		return payloadLengthLimit
	case GoAway:
		return 8
	case MaxPushID:
		return 8
	case PriorityUpdateRequestStream:
		return payloadLengthLimit
	case AcceptCH:
		return payloadLengthLimit
	case Origin:
		return payloadLengthLimit
	default:
		panic("non-buffered frame in maxFrameLength")
	}
}
