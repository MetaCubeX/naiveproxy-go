// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/core/spdy_framer.{h,cc} in NaiveProxy v154.0.8037.49-5.

package http2

import (
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/hpack"
)

func packStreamDependencyValues(exclusive bool, parentStreamID uint32) uint32 {
	parent := parentStreamID & decoder.StreamIDMask
	var eBit uint32
	if exclusive {
		eBit = 0x80000000
	}
	return parent | eBit
}

const (
	noFlags                 byte = 0
	padLengthFieldSize           = 1
	oneSettingParameterSize      = 6
)

type CompressionOption uint8

const (
	EnableCompression CompressionOption = iota
	DisableCompression
	DisableHuffman
)

type Framer struct {
	hpackEncoder      *hpack.HpackEncoder
	compressionOption CompressionOption
}

func writePayloadWithContinuation(builder *FrameBuilder, hpackEncoding []byte, streamID uint32,
	frameType decoder.FrameType, paddingPayloadLen int) bool {
	var endFlag, flags byte
	if frameType == decoder.Headers {
		endFlag = decoder.FlagEndHeaders
	} else if frameType == decoder.PushPromise {
		endFlag = decoder.FlagEndHeaders
	}

	firstPayloadSize := uint(MaxControlFrameSendSize - builder.totalLength() - paddingPayloadLen)
	if firstPayloadSize > uint(len(hpackEncoding)) {
		firstPayloadSize = uint(len(hpackEncoding))
	}
	bytesRemaining := len(hpackEncoding) - int(firstPayloadSize)
	ret := builder.WriteBytes(hpackEncoding[:len(hpackEncoding)-bytesRemaining])
	if paddingPayloadLen > 0 {
		padding := make([]byte, paddingPayloadLen)
		ret = builder.WriteBytes(padding) && ret
	}
	for bytesRemaining > 0 && ret {
		bytesToWrite := bytesRemaining
		if bytesToWrite > MaxControlFrameSendSize-continuationFrameMinimumSize {
			bytesToWrite = MaxControlFrameSendSize - continuationFrameMinimumSize
		}
		if bytesRemaining == bytesToWrite {
			flags |= endFlag
		}
		ret = builder.BeginNewFrameWithLength(decoder.Continuation, flags, streamID, bytesToWrite) && ret
		start := len(hpackEncoding) - bytesRemaining
		ret = builder.WriteBytes(hpackEncoding[start:start+bytesToWrite]) && ret
		bytesRemaining -= bytesToWrite
	}
	return ret
}

func serializeDataBuilderHelper(dataIR *DataIR) (flags byte, sizeWithPadding int) {
	numPaddingFields := 0
	if dataIR.Fin {
		flags = decoder.FlagEndStream
	}
	if dataIR.padded {
		flags |= decoder.FlagPadded
		numPaddingFields++
	}
	sizeWithPadding = numPaddingFields + len(dataIR.Data) + dataIR.paddingPayloadLen + DataFrameMinimumSize
	return flags, sizeWithPadding
}

func serializeSettingsBuilderHelper(settings *SettingsIR, values SettingsMap) (flags byte, size int) {
	if settings.IsAck {
		flags |= decoder.FlagAck
	}
	size = settingsFrameMinimumSize + len(values)*oneSettingParameterSize
	return flags, size
}

func NewFramer(option CompressionOption) *Framer {
	return &Framer{compressionOption: option}
}

func (f *Framer) SerializeData(dataIR *DataIR) []byte {
	flags, sizeWithPadding := serializeDataBuilderHelper(dataIR)
	builder := NewFrameBuilder(sizeWithPadding)
	builder.beginNewFrame(decoder.Data, flags, dataIR.StreamID)
	if dataIR.padded {
		builder.WriteUInt8(byte(dataIR.paddingPayloadLen & 0xff))
	}
	builder.WriteBytes(dataIR.Data)
	if dataIR.paddingPayloadLen > 0 {
		padding := make([]byte, dataIR.paddingPayloadLen)
		builder.WriteBytes(padding)
	}
	return builder.Take()
}

func (f *Framer) SerializeRstStream(rstStream *RstStreamIR) []byte {
	expectedLength := RstStreamFrameSize
	builder := NewFrameBuilder(expectedLength)
	builder.beginNewFrame(decoder.RstStream, 0, rstStream.StreamID)
	builder.WriteUInt32(uint32(rstStream.ErrorCode))
	return builder.Take()
}

func (f *Framer) SerializeSettings(settings *SettingsIR) []byte {
	values := settings.Values
	flags, size := serializeSettingsBuilderHelper(settings, values)
	builder := NewFrameBuilder(size)
	builder.beginNewFrame(decoder.Settings, flags, 0)
	if settings.IsAck {
		return builder.Take()
	}
	for _, it := range values.InOrder() {
		settingID := int(it.Parameter)
		builder.writeUInt16(uint16(settingID))
		builder.WriteUInt32(it.Value)
	}
	return builder.Take()
}

func (f *Framer) SerializePing(ping *PingIR) []byte {
	builder := NewFrameBuilder(pingFrameSize)
	var flags byte
	if ping.IsAck {
		flags |= decoder.FlagAck
	}
	builder.beginNewFrame(decoder.Ping, flags, 0)
	builder.writeUInt64(ping.ID)
	return builder.Take()
}

func (f *Framer) SerializeGoAway(goaway *GoAwayIR) []byte {
	expectedLength := goAwayFrameMinimumSize
	expectedLength += len(goaway.Description)
	builder := NewFrameBuilder(expectedLength)
	builder.beginNewFrame(decoder.GoAway, 0, 0)
	builder.WriteUInt32(goaway.LastGoodStreamID)
	builder.WriteUInt32(uint32(goaway.ErrorCode))
	if goaway.Description != "" {
		builder.WriteBytes([]byte(goaway.Description))
	}
	return builder.Take()
}

func (f *Framer) serializeHeadersBuilderHelper(headers *HeadersIR) (
	flags byte, size int, hpackEncoding []byte, weight int, lengthField int) {
	if headers.Fin {
		flags |= decoder.FlagEndStream
	}
	flags |= decoder.FlagEndHeaders
	if headers.HasPriority {
		flags |= decoder.FlagPriority
	}
	if headers.padded {
		flags |= decoder.FlagPadded
	}

	size = headersFrameMinimumSize
	if headers.padded {
		size += padLengthFieldSize
		size += headers.paddingPayloadLen
	}
	if headers.HasPriority {
		weight = clampHTTP2Weight(headers.Weight)
		size += 5
	}

	hpackEncoding = f.HpackEncoder().EncodeHeaderBlock(headers.HeaderBlock)
	size += len(hpackEncoding)
	if size > MaxControlFrameSendSize {
		size += getNumberRequiredContinuationFrames(size) * continuationFrameMinimumSize
		flags &^= decoder.FlagEndHeaders
	}

	if headers.padded {
		lengthField += padLengthFieldSize
	}
	if headers.HasPriority {
		lengthField += 4 // Dependency.
		lengthField++    // Weight.
	}
	lengthField += headers.paddingPayloadLen
	lengthField += len(hpackEncoding)
	if lengthField > MaxControlFrameSendSize-decoder.FrameHeaderSize {
		lengthField = MaxControlFrameSendSize - decoder.FrameHeaderSize
	}
	return flags, size, hpackEncoding, weight, lengthField
}

func (f *Framer) SerializeHeaders(headers *HeadersIR) []byte {
	flags, size, hpackEncoding, weight, lengthField := f.serializeHeadersBuilderHelper(headers)
	builder := NewFrameBuilder(size)
	builder.BeginNewFrameWithLength(decoder.Headers, flags, headers.StreamID, lengthField)
	paddingPayloadLen := 0
	if headers.padded {
		builder.WriteUInt8(byte(headers.paddingPayloadLen))
		paddingPayloadLen = headers.paddingPayloadLen
	}
	if headers.HasPriority {
		builder.WriteUInt32(packStreamDependencyValues(headers.Exclusive, headers.ParentStreamID))
		builder.WriteUInt8(byte(weight - 1))
	}
	writePayloadWithContinuation(&builder, hpackEncoding, headers.StreamID, decoder.Headers, paddingPayloadLen)
	// SpdySession::OnSendCompressedFrame only reports UMA statistics.
	return builder.Take()
}

func (f *Framer) SerializeWindowUpdate(windowUpdate *WindowUpdateIR) []byte {
	builder := NewFrameBuilder(windowUpdateFrameSize)
	builder.beginNewFrame(decoder.WindowUpdate, noFlags, windowUpdate.StreamID)
	builder.WriteUInt32(uint32(windowUpdate.Delta))
	return builder.Take()
}

func (f *Framer) SerializePriority(priority *PriorityIR) []byte {
	builder := NewFrameBuilder(priorityFrameSize)
	builder.beginNewFrame(decoder.Priority, noFlags, priority.StreamID)
	builder.WriteUInt32(packStreamDependencyValues(priority.Exclusive, priority.ParentStreamID))
	builder.WriteUInt8(byte(priority.Weight - 1))
	return builder.Take()
}

func (f *Framer) SerializePriorityUpdate(priorityUpdate *PriorityUpdateIR) []byte {
	totalSize := priorityUpdateFrameMinimumSize + len(priorityUpdate.PriorityFieldValue)
	builder := NewFrameBuilder(totalSize)
	builder.beginNewFrame(decoder.PriorityUpdate, noFlags, priorityUpdate.StreamID)
	builder.WriteUInt32(priorityUpdate.PrioritizedStreamID)
	builder.WriteBytes([]byte(priorityUpdate.PriorityFieldValue))
	return builder.Take()
}

func (f *Framer) SerializeUnknown(unknown *UnknownIR) []byte {
	totalSize := decoder.FrameHeaderSize + len(unknown.payload)
	builder := NewFrameBuilder(totalSize)
	builder.beginNewUncheckedFrame(byte(unknown.Type), unknown.Flags, unknown.StreamID, unknown.length)
	builder.WriteBytes(unknown.payload)
	return builder.Take()
}

type frameSerializationVisitor struct {
	framer *Framer
	frame  []byte
}

func newFrameSerializationVisitor(framer *Framer) frameSerializationVisitor {
	return frameSerializationVisitor{framer: framer}
}

func (v *frameSerializationVisitor) releaseSerializedFrame() []byte {
	frame := v.frame
	v.frame = nil
	return frame
}

func (v *frameSerializationVisitor) VisitData(data *DataIR) {
	v.frame = v.framer.SerializeData(data)
}

func (v *frameSerializationVisitor) VisitRstStream(rstStream *RstStreamIR) {
	v.frame = v.framer.SerializeRstStream(rstStream)
}

func (v *frameSerializationVisitor) VisitSettings(settings *SettingsIR) {
	v.frame = v.framer.SerializeSettings(settings)
}

func (v *frameSerializationVisitor) VisitPing(ping *PingIR) {
	v.frame = v.framer.SerializePing(ping)
}

func (v *frameSerializationVisitor) VisitGoAway(goaway *GoAwayIR) {
	v.frame = v.framer.SerializeGoAway(goaway)
}

func (v *frameSerializationVisitor) VisitHeaders(headers *HeadersIR) {
	v.frame = v.framer.SerializeHeaders(headers)
}

func (v *frameSerializationVisitor) VisitWindowUpdate(windowUpdate *WindowUpdateIR) {
	v.frame = v.framer.SerializeWindowUpdate(windowUpdate)
}

func (v *frameSerializationVisitor) VisitPriority(priority *PriorityIR) {
	v.frame = v.framer.SerializePriority(priority)
}

func (v *frameSerializationVisitor) VisitPriorityUpdate(priorityUpdate *PriorityUpdateIR) {
	v.frame = v.framer.SerializePriorityUpdate(priorityUpdate)
}

func (v *frameSerializationVisitor) VisitUnknown(unknown *UnknownIR) {
	v.frame = v.framer.SerializeUnknown(unknown)
}

func (f *Framer) SerializeFrame(frame FrameIR) []byte {
	visitor := newFrameSerializationVisitor(f)
	frame.Visit(&visitor)
	return visitor.releaseSerializedFrame()
}

func (f *Framer) HpackEncoder() *hpack.HpackEncoder {
	if f.hpackEncoder == nil {
		f.hpackEncoder = hpack.NewHpackEncoder()
		switch f.compressionOption {
		case DisableCompression:
			f.hpackEncoder.DisableCompression()
		case DisableHuffman:
			f.hpackEncoder.DisableHuffman()
		case EnableCompression:
		}
	}
	return f.hpackEncoder
}

func (f *Framer) UpdateHeaderEncoderTableSize(value uint32) {
	f.HpackEncoder().ApplyHeaderTableSizeSetting(uint64(value))
}

func (f *Framer) HeaderEncoderTableSize() uint64 {
	if f.hpackEncoder == nil {
		return decoder.DefaultHeaderTableSize
	} else {
		return f.hpackEncoder.CurrentHeaderTableSizeSetting()
	}
}
