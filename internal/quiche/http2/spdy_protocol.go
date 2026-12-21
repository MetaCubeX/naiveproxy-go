// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/core/spdy_protocol.{h,cc} in NaiveProxy v154.0.8037.49-5.

package http2

import (
	"bytes"
	"sort"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

const (
	SessionFlowControlStreamID    uint32            = 0
	http2DefaultFramePayloadLimit                   = 1 << 14
	MaxControlFrameSendSize                         = http2DefaultFramePayloadLimit - 1
	ConnectionHeaderPrefix                          = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	AcceptCH                      decoder.FrameType = 0x89
)

// SpdyKnownSettingsId also includes these extensions to the RFC 7540
// SettingsParameter values. SETTINGS_EXPERIMENT_SCHEDULER lies outside
// the range checked by ParseSettingsId.
type knownSettingsID decoder.SettingsParameter

const (
	settingsMin                                        = decoder.HeaderTableSize
	EnableConnectProtocol    decoder.SettingsParameter = 0x8
	DeprecateHTTP2Priorities decoder.SettingsParameter = 0x9
	settingsMax                                        = DeprecateHTTP2Priorities
	ExperimentScheduler      decoder.SettingsParameter = 0xff45
)

type SettingsMap map[decoder.SettingsParameter]uint32

const (
	HTTP2AuthorityHeader = ":authority"
	HTTP2MethodHeader    = ":method"
	HTTP2PathHeader      = ":path"
	HTTP2SchemeHeader    = ":scheme"
	HTTP2StatusHeader    = ":status"
)

// InOrder supplies std::map iteration order for Go callers.
func (m SettingsMap) InOrder() []decoder.SettingFields {
	v := make([]decoder.SettingFields, 0, len(m))
	for p, n := range m {
		v = append(v, decoder.SettingFields{Parameter: p, Value: n})
	}
	sort.Slice(v, func(i, j int) bool { return v[i].Parameter < v[j].Parameter })
	return v
}

const (
	lengthMask               = 0xffffff
	v3LowestPriority         = 7
	http2MinStreamWeight     = 1
	http2MaxStreamWeight     = 256
	http2DefaultStreamWeight = 16

	DataFrameMinimumSize           = decoder.FrameHeaderSize
	headersFrameMinimumSize        = decoder.FrameHeaderSize
	priorityFrameSize              = decoder.FrameHeaderSize + 5
	RstStreamFrameSize             = decoder.FrameHeaderSize + 4
	settingsFrameMinimumSize       = decoder.FrameHeaderSize
	pingFrameSize                  = decoder.FrameHeaderSize + 8
	goAwayFrameMinimumSize         = decoder.FrameHeaderSize + 8
	windowUpdateFrameSize          = decoder.FrameHeaderSize + 4
	continuationFrameMinimumSize   = decoder.FrameHeaderSize
	priorityUpdateFrameMinimumSize = decoder.FrameHeaderSize + 4
)

func clampSpdy3Priority(priority uint8) uint8 {
	if priority > v3LowestPriority {
		return v3LowestPriority
	}
	return priority
}

func clampHTTP2Weight(weight int) int {
	if weight < http2MinStreamWeight {
		return http2MinStreamWeight
	}
	if weight > http2MaxStreamWeight {
		return http2MaxStreamWeight
	}
	return weight
}

func Spdy3PriorityToHTTP2Weight(priority uint8) int {
	priority = clampSpdy3Priority(priority)
	const steps = float32(255.9) / 7
	return int(steps*(7-float32(priority))) + 1
}

func HTTP2WeightToSpdy3Priority(weight int) uint8 {
	weight = clampHTTP2Weight(weight)
	const steps = float32(255.9) / 7
	return uint8(7 - float32(weight-1)/steps)
}

func parseFrameType(frameTypeField byte) decoder.FrameType { return decoder.FrameType(frameTypeField) }

func serializeFrameType(frameType decoder.FrameType) byte { return byte(frameType) }

func IsValidHTTP2FrameStreamID(currentFrameStreamID uint32, frameTypeField decoder.FrameType) bool {
	if currentFrameStreamID == 0 {
		switch frameTypeField {
		case decoder.Data, decoder.Headers, decoder.Priority, decoder.RstStream, decoder.Continuation, decoder.PushPromise:
			return false
		default:
			return true
		}
	} else {
		switch frameTypeField {
		case decoder.GoAway, decoder.Settings, decoder.Ping:
			return false
		default:
			return true
		}
	}
}

func parseSettingsID(wireSettingID decoder.SettingsParameter, settingID *knownSettingsID) bool {
	if wireSettingID != ExperimentScheduler &&
		(wireSettingID < settingsMin || wireSettingID > settingsMax) {
		return false
	}
	*settingID = knownSettingsID(wireSettingID)
	switch decoder.SettingsParameter(*settingID) {
	case decoder.HeaderTableSize, decoder.EnablePush, decoder.MaxConcurrentStreams,
		decoder.InitialWindowSize, decoder.MaxFrameSize, decoder.MaxHeaderListSize,
		EnableConnectProtocol, DeprecateHTTP2Priorities, ExperimentScheduler:
		return true
	}
	return false
}

func ParseErrorCode(wireErrorCode decoder.ErrorCode) decoder.ErrorCode {
	if wireErrorCode > decoder.HTTP11Required {
		return decoder.InternalError
	}
	return wireErrorCode
}

func getNumberRequiredContinuationFrames(size int) int {
	overflow := size - MaxControlFrameSendSize
	payloadSize := MaxControlFrameSendSize - continuationFrameMinimumSize
	return (overflow-1)/payloadSize + 1
}

// FrameIR and FrameVisitor expose the outgoing frame types used by the
// client. A serialized frame owns its byte slice, including CONTINUATIONs.
type FrameIR interface {
	Visit(visitor FrameVisitor)
}

type DataIR struct {
	StreamID          uint32
	Fin               bool
	Data              []byte
	padded            bool
	paddingPayloadLen int
}

// BufferedSpdyFramer passes a string_view. SpdyDataIR's template constructor
// copies that view into the string owned by the frame.
func NewDataIR(streamID uint32, data []byte) *DataIR {
	return &DataIR{StreamID: streamID, Data: bytes.Clone(data)}
}

func (data *DataIR) SetPaddingLen(paddingLen int) {
	data.padded = true
	data.paddingPayloadLen = paddingLen - 1
}

func (data *DataIR) Visit(visitor FrameVisitor) { visitor.VisitData(data) }

type RstStreamIR struct {
	StreamID  uint32
	ErrorCode decoder.ErrorCode
}

func NewRstStreamIR(streamID uint32, errorCode decoder.ErrorCode) *RstStreamIR {
	rstStream := &RstStreamIR{StreamID: streamID}
	rstStream.ErrorCode = errorCode
	return rstStream
}

func (rstStream *RstStreamIR) Visit(visitor FrameVisitor) { visitor.VisitRstStream(rstStream) }

type SettingsIR struct {
	Values SettingsMap
	IsAck  bool
}

func NewSettingsIR() *SettingsIR { return &SettingsIR{Values: make(SettingsMap)} }

func (settings *SettingsIR) AddSetting(id decoder.SettingsParameter, value int32) {
	settings.Values[id] = uint32(value)
}

func (settings *SettingsIR) Visit(visitor FrameVisitor) { visitor.VisitSettings(settings) }

type PingIR struct {
	ID    uint64
	IsAck bool
}

func NewPingIR(id uint64) *PingIR { return &PingIR{ID: id} }

func (ping *PingIR) Visit(visitor FrameVisitor) { visitor.VisitPing(ping) }

type GoAwayIR struct {
	LastGoodStreamID uint32
	ErrorCode        decoder.ErrorCode
	Description      string
}

func NewGoAwayIR(lastGoodStreamID uint32, errorCode decoder.ErrorCode, description string) *GoAwayIR {
	goaway := &GoAwayIR{Description: description}
	goaway.LastGoodStreamID = lastGoodStreamID
	goaway.ErrorCode = errorCode
	return goaway
}

func (goaway *GoAwayIR) Visit(visitor FrameVisitor) { visitor.VisitGoAway(goaway) }

type HeadersIR struct {
	StreamID          uint32
	Fin               bool
	HeaderBlock       *common.HttpHeaderBlock
	HasPriority       bool
	Weight            int
	ParentStreamID    uint32
	Exclusive         bool
	padded            bool
	paddingPayloadLen int
}

func NewHeadersIR(streamID uint32, headerBlock *common.HttpHeaderBlock) *HeadersIR {
	return &HeadersIR{StreamID: streamID, HeaderBlock: headerBlock, Weight: http2DefaultStreamWeight}
}

func (headers *HeadersIR) Visit(visitor FrameVisitor) { visitor.VisitHeaders(headers) }

func (headers *HeadersIR) SetPaddingLen(paddingLen int) {
	headers.padded = true
	headers.paddingPayloadLen = paddingLen - 1
}

type WindowUpdateIR struct {
	StreamID uint32
	Delta    int32
}

func NewWindowUpdateIR(streamID uint32, delta int32) *WindowUpdateIR {
	windowUpdate := &WindowUpdateIR{StreamID: streamID}
	windowUpdate.Delta = delta
	return windowUpdate
}

func (windowUpdate *WindowUpdateIR) Visit(visitor FrameVisitor) {
	visitor.VisitWindowUpdate(windowUpdate)
}

type PriorityIR struct {
	StreamID       uint32
	ParentStreamID uint32
	Weight         int
	Exclusive      bool
}

func NewPriorityIR(streamID, parentStreamID uint32, weight int, exclusive bool) *PriorityIR {
	return &PriorityIR{StreamID: streamID, ParentStreamID: parentStreamID, Weight: weight, Exclusive: exclusive}
}

func (priority *PriorityIR) Visit(visitor FrameVisitor) { visitor.VisitPriority(priority) }

type PriorityUpdateIR struct {
	StreamID            uint32
	PrioritizedStreamID uint32
	PriorityFieldValue  string
}

func NewPriorityUpdateIR(streamID, prioritizedStreamID uint32, priorityFieldValue string) *PriorityUpdateIR {
	return &PriorityUpdateIR{StreamID: streamID, PrioritizedStreamID: prioritizedStreamID, PriorityFieldValue: priorityFieldValue}
}

func (priorityUpdate *PriorityUpdateIR) Visit(visitor FrameVisitor) {
	visitor.VisitPriorityUpdate(priorityUpdate)
}

type UnknownIR struct {
	StreamID uint32
	Type     decoder.FrameType
	Flags    byte
	length   int
	payload  []byte
}

func NewUnknownIR(streamID uint32, frameType decoder.FrameType, flags byte, payload []byte) *UnknownIR {
	return &UnknownIR{StreamID: streamID, Type: frameType, Flags: flags, length: len(payload), payload: bytes.Clone(payload)}
}

func (unknown *UnknownIR) Visit(visitor FrameVisitor) { visitor.VisitUnknown(unknown) }

type FrameVisitor interface {
	VisitRstStream(*RstStreamIR)
	VisitSettings(*SettingsIR)
	VisitPing(*PingIR)
	VisitGoAway(*GoAwayIR)
	VisitHeaders(*HeadersIR)
	VisitWindowUpdate(*WindowUpdateIR)
	VisitPriority(*PriorityIR)
	VisitData(*DataIR)
	VisitPriorityUpdate(*PriorityUpdateIR)
	VisitUnknown(*UnknownIR)
}
