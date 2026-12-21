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
	spdyFramerError   FramerError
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
	d.spdyState = ReadyForFrame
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
	for len(data) > 0 && d.spdyState != StateError {
		processed := d.processInputFrame(data)
		data = data[processed:]
		totalProcessed += processed
		if processed == 0 {
			break
		}
	}
	return totalProcessed
}

func (d *DecoderAdapter) State() SpdyState           { return d.spdyState }
func (d *DecoderAdapter) FramerError() FramerError   { return d.spdyFramerError }
func (d *DecoderAdapter) ProbableHTTPResponse() bool { return d.latchedProbableHTTPResponse }

func (d *DecoderAdapter) StopProcessing() {
	d.setSpdyErrorAndNotify(StopProcessing, "Ignoring further events on this connection.")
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
		d.setSpdyErrorAndNotify(UnexpectedFrame, "")
		return false
	}

	if !header.Type.Supported() {
		if d.extension != nil {
			return true
		}
		validStream := d.visitor.OnUnknownFrame(header.StreamID, rawFrameType)
		if !validStream {
			d.setSpdyErrorAndNotify(InvalidControlFrame, "")
			return false
		}
		return true
	}

	frameType := toSpdyFrameType(header.Type)
	if !IsValidHTTP2FrameStreamID(header.StreamID, frameType) {
		d.setSpdyErrorAndNotify(InvalidStreamID, "")
		return false
	}
	if d.hasExpectedFrameType && header.Type != d.expectedFrameType {
		d.setSpdyErrorAndNotify(UnexpectedFrame, "")
		return false
	}
	if !d.hasExpectedFrameType && header.Type == decoder.Continuation {
		d.setSpdyErrorAndNotify(UnexpectedFrame, "")
		return false
	}
	if header.Type == decoder.Data {
		validFlags := decoder.FlagPadded | decoder.FlagEndStream
		if header.HasAnyFlags(^validFlags) {
			d.setSpdyErrorAndNotify(InvalidDataFrameFlags, "")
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
			d.setSpdyErrorAndNotify(UnexpectedFrame, "")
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
			d.setSpdyErrorAndNotify(InvalidControlFrame, "")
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
		d.setSpdyErrorAndNotify(InvalidControlFrame, "")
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
			d.setSpdyErrorAndNotify(InvalidDataFrameFlags, "")
			return
		}
		d.visitor.OnStreamPadding(header.StreamID, 1)
	}
	d.setSpdyErrorAndNotify(InvalidPadding, "")
}

func (d *DecoderAdapter) OnFrameSizeError(header decoder.FrameHeader) {
	if int(header.PayloadLength) > d.maxFrameSize {
		if header.Type == decoder.Data {
			d.setSpdyErrorAndNotify(OversizedPayload, "")
		} else {
			d.setSpdyErrorAndNotify(ControlPayloadTooLarge, "")
		}
		return
	}
	switch header.Type {
	case decoder.GoAway, decoder.AltSvc:
		d.setSpdyErrorAndNotify(InvalidControlFrame, "")
	default:
		d.setSpdyErrorAndNotify(InvalidControlFrameSize, "")
	}
}

func (d *DecoderAdapter) processInputFrame(data []byte) int {
	db := decoder.New(data)
	status := d.frameDecoder.DecodeFrame(&db)
	if d.spdyState != StateError {
		d.determineSpdyState(status)
	} else {
		if d.spdyFramerError == InvalidPadding && d.hasFrameHeader &&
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
				d.setSpdyState(IgnoreRemainingPayload)
			} else if d.hasFrameHeader && d.frameType() == decoder.Data {
				if d.isReadingPaddingLength() {
					d.setSpdyState(ReadDataFramePaddingLength)
				} else if d.isSkippingPadding() {
					d.setSpdyState(ConsumePadding)
				} else {
					d.setSpdyState(ForwardStreamFrame)
				}
			} else {
				d.setSpdyState(ControlFramePayload)
			}
		} else {
			d.setSpdyState(ReadingCommonHeader)
		}
	case decoder.DecodeError:
		if d.isDiscardingPayload() {
			if d.remainingTotalPayload() == 0 {
				tmp := decoder.New(nil)
				decodeStatus := d.frameDecoder.DecodeFrame(&tmp)
				if decodeStatus != decoder.DecodeDone {
					d.setSpdyErrorAndNotify(InternalFramerError, "")
				} else if d.spdyFramerError == NoError {
					d.resetBetweenFrames()
				}
			} else {
				d.setSpdyState(IgnoreRemainingPayload)
			}
		} else {
			d.setSpdyErrorAndNotify(InvalidControlFrame, "")
		}
	}
}

func (d *DecoderAdapter) resetBetweenFrames() {
	d.decodedFrameHeader = false
	d.hasFrameHeader = false
	d.setSpdyState(ReadyForFrame)
}

func (d *DecoderAdapter) setSpdyState(v SpdyState) { d.spdyState = v }

func (d *DecoderAdapter) setSpdyErrorAndNotify(err FramerError, detailedError string) {
	if d.HasError() {
		return
	}
	d.spdyFramerError = err
	d.setSpdyState(StateError)
	d.frameDecoder.SetListener(d.noOpListener)
	d.visitor.OnError(err, detailedError)
}

func (d *DecoderAdapter) HasError() bool {
	if d.spdyState == StateError {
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
		d.setSpdyErrorAndNotify(UnexpectedFrame, "")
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
	d.setSpdyErrorAndNotify(InvalidStreamID, "")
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
	d.setSpdyErrorAndNotify(InvalidStreamID, "")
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
		d.setSpdyErrorAndNotify(InternalFramerError, "")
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
	OnError(err FramerError, detail string)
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
