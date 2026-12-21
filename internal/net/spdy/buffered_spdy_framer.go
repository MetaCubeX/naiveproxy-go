// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/buffered_spdy_framer.{h,cc} in NaiveProxy v154.0.8037.49-5.

// Package spdy adapts QUICHE HTTP/2 framing to Chromium session events.
package spdy

import (
	"time"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/hpack"
)

type BufferedFramerVisitor interface {
	OnError(http2.SpdyFramerError)
	OnStreamError(streamID uint32, description string)
	OnHeaders(streamID uint32, hasPriority bool, weight int, parentStreamID uint32, exclusive, fin bool, headers *common.HttpHeaderBlock, recvFirstByteTime time.Time)
	OnDataFrameHeader(streamID uint32, length int, fin bool)
	OnStreamFrameData(streamID uint32, data []byte)
	OnStreamEnd(streamID uint32)
	OnStreamPadding(streamID uint32, n int)
	OnSettings()
	OnSetting(id decoder.SettingsParameter, value uint32)
	OnSettingsAck()
	OnSettingsEnd()
	OnPing(uniqueID uint64, isAck bool)
	OnRstStream(streamID uint32, errorCode decoder.ErrorCode)
	OnGoAway(lastAcceptedStreamID uint32, errorCode decoder.ErrorCode, debugData string)
	OnWindowUpdate(streamID uint32, deltaWindowSize int)
	OnPushPromise(streamID, promisedStreamID uint32, block *common.HttpHeaderBlock)
	OnAltSvc(streamID uint32, origin string, services []http2.AlternativeService)
	OnUnknownFrame(streamID uint32, frameType decoder.FrameType) bool
}

const goAwayDebugDataMaxSize = 1024

type controlFrameFields struct {
	frameType         decoder.FrameType
	streamID          uint32
	promisedStreamID  uint32
	hasPriority       bool
	weight            int
	parentStreamID    uint32
	exclusive         bool
	fin               bool
	recvFirstByteTime time.Time
}

type goAwayFields struct {
	lastAcceptedStreamID uint32
	errorCode            decoder.ErrorCode
	debugData            []byte
}

type BufferedFramer struct {
	http2.NoOpVisitor
	spdyFramer         *http2.Framer
	deframer           *http2.DecoderAdapter
	visitor            BufferedFramerVisitor
	framesReceived     int32
	controlFrameFields controlFrameFields
	goAwayFields       goAwayFields
	coalescer          *HeaderCoalescer
	maxHeaderListSize  uint32
	timeFunc           func() time.Time
}

func NewBufferedFramer(maxHeaderListSize uint32, timeFunc func() time.Time) *BufferedFramer {
	b := &BufferedFramer{
		spdyFramer:        http2.NewFramer(http2.EnableCompression),
		deframer:          http2.NewDecoderAdapter(),
		maxHeaderListSize: maxHeaderListSize,
		timeFunc:          timeFunc,
	}
	b.deframer.HpackDecoder().SetMaxDecodeBufferSizeBytes(uint64(maxHeaderListSize))
	return b
}

func (b *BufferedFramer) SetVisitor(visitor BufferedFramerVisitor) {
	b.visitor = visitor
	b.deframer.SetVisitor(b)
}

func (b *BufferedFramer) OnError(spdyFramerError http2.SpdyFramerError, _ string) {
	b.visitor.OnError(spdyFramerError)
}

func (b *BufferedFramer) OnHeaders(streamID uint32, _ int, hasPriority bool, weight int, parentStreamID uint32, exclusive, fin, _ bool) {
	b.framesReceived++
	b.controlFrameFields = controlFrameFields{}
	b.controlFrameFields.frameType = decoder.Headers
	b.controlFrameFields.streamID = streamID
	b.controlFrameFields.hasPriority = hasPriority
	if b.controlFrameFields.hasPriority {
		b.controlFrameFields.weight = weight
		b.controlFrameFields.parentStreamID = parentStreamID
		b.controlFrameFields.exclusive = exclusive
	}
	b.controlFrameFields.fin = fin
	b.controlFrameFields.recvFirstByteTime = b.timeFunc()
}

func (b *BufferedFramer) OnDataFrameHeader(streamID uint32, length int, fin bool) {
	b.framesReceived++
	b.visitor.OnDataFrameHeader(streamID, length, fin)
}

func (b *BufferedFramer) OnStreamFrameData(streamID uint32, data []byte) {
	b.visitor.OnStreamFrameData(streamID, data)
}

func (b *BufferedFramer) OnStreamEnd(streamID uint32) { b.visitor.OnStreamEnd(streamID) }

func (b *BufferedFramer) OnStreamPadLength(streamID uint32, _ int) {
	b.visitor.OnStreamPadding(streamID, 1)
}

func (b *BufferedFramer) OnStreamPadding(streamID uint32, length int) {
	b.visitor.OnStreamPadding(streamID, length)
}

func (b *BufferedFramer) OnHeaderFrameStart(streamID uint32) hpack.HeadersHandler {
	b.coalescer = NewHeaderCoalescer(b.maxHeaderListSize)
	return b.coalescer
}

func (b *BufferedFramer) OnHeaderFrameEnd(streamID uint32) {
	if b.coalescer.ErrorSeen() {
		b.visitor.OnStreamError(streamID, "Could not parse Spdy Control Frame Header.")
		b.controlFrameFields = controlFrameFields{}
		return
	}
	frame := &b.controlFrameFields
	switch frame.frameType {
	case decoder.Headers:
		b.visitor.OnHeaders(frame.streamID, frame.hasPriority, frame.weight,
			frame.parentStreamID, frame.exclusive, frame.fin,
			b.coalescer.ReleaseHeaders(), frame.recvFirstByteTime)
	case decoder.PushPromise:
		b.visitor.OnPushPromise(frame.streamID, frame.promisedStreamID, b.coalescer.ReleaseHeaders())
	}
	b.controlFrameFields = controlFrameFields{}
}

func (b *BufferedFramer) OnSettings() { b.visitor.OnSettings() }

func (b *BufferedFramer) OnSetting(id decoder.SettingsParameter, value uint32) {
	b.visitor.OnSetting(id, value)
}

func (b *BufferedFramer) OnSettingsAck()                     { b.visitor.OnSettingsAck() }
func (b *BufferedFramer) OnSettingsEnd()                     { b.visitor.OnSettingsEnd() }
func (b *BufferedFramer) OnPing(uniqueID uint64, isAck bool) { b.visitor.OnPing(uniqueID, isAck) }

func (b *BufferedFramer) OnRstStream(streamID uint32, errorCode decoder.ErrorCode) {
	b.visitor.OnRstStream(streamID, errorCode)
}

func (b *BufferedFramer) OnGoAway(lastAcceptedStreamID uint32, errorCode decoder.ErrorCode) {
	b.goAwayFields = goAwayFields{}
	b.goAwayFields.lastAcceptedStreamID = lastAcceptedStreamID
	b.goAwayFields.errorCode = errorCode
}

func (b *BufferedFramer) OnGoAwayFrameData(data []byte) bool {
	if len(data) > 0 {
		if len(b.goAwayFields.debugData) < goAwayDebugDataMaxSize {
			available := goAwayDebugDataMaxSize - len(b.goAwayFields.debugData)
			if len(data) > available {
				data = data[:available]
			}
			b.goAwayFields.debugData = append(b.goAwayFields.debugData, data...)
		}
		return true
	}
	b.visitor.OnGoAway(b.goAwayFields.lastAcceptedStreamID, b.goAwayFields.errorCode, string(b.goAwayFields.debugData))
	b.goAwayFields = goAwayFields{}
	return true
}

func (b *BufferedFramer) OnWindowUpdate(streamID uint32, deltaWindowSize int) {
	b.visitor.OnWindowUpdate(streamID, deltaWindowSize)
}

func (b *BufferedFramer) OnPushPromise(streamID, promisedStreamID uint32, _ bool) {
	b.framesReceived++
	b.controlFrameFields = controlFrameFields{}
	b.controlFrameFields.frameType = decoder.PushPromise
	b.controlFrameFields.streamID = streamID
	b.controlFrameFields.promisedStreamID = promisedStreamID
	b.controlFrameFields.recvFirstByteTime = b.timeFunc()
}

func (b *BufferedFramer) OnAltSvc(streamID uint32, origin string, services []http2.AlternativeService) {
	b.visitor.OnAltSvc(streamID, origin, services)
}

func (b *BufferedFramer) OnContinuation(uint32, int, bool) {}

func (b *BufferedFramer) OnUnknownFrame(streamID uint32, frameType decoder.FrameType) bool {
	return b.visitor.OnUnknownFrame(streamID, frameType)
}

func (b *BufferedFramer) ProcessInput(data []byte) int { return b.deframer.ProcessInput(data) }

func (b *BufferedFramer) UpdateHeaderDecoderTableSize(value uint32) {
	b.deframer.HpackDecoder().ApplyHeaderTableSizeSetting(value)
}

func (b *BufferedFramer) SpdyFramerError() http2.SpdyFramerError { return b.deframer.SpdyFramerError() }
func (b *BufferedFramer) State() http2.SpdyState                 { return b.deframer.State() }
func (b *BufferedFramer) HasError() bool                         { return b.deframer.HasError() }

func (b *BufferedFramer) CreateRstStream(streamID uint32, errorCode decoder.ErrorCode) []byte {
	rstIR := http2.NewRstStreamIR(streamID, errorCode)
	return b.spdyFramer.SerializeRstStream(rstIR)
}

func (b *BufferedFramer) CreateSettings(values http2.SettingsMap) []byte {
	settingsIR := http2.NewSettingsIR()
	for _, it := range values.InOrder() {
		settingsIR.AddSetting(it.Parameter, int32(it.Value))
	}
	return b.spdyFramer.SerializeSettings(settingsIR)
}

func (b *BufferedFramer) CreatePingFrame(uniqueID uint64, isAck bool) []byte {
	pingIR := http2.NewPingIR(uniqueID)
	pingIR.IsAck = isAck
	return b.spdyFramer.SerializePing(pingIR)
}

func (b *BufferedFramer) CreateWindowUpdate(streamID, deltaWindowSize uint32) []byte {
	updateIR := http2.NewWindowUpdateIR(streamID, int32(deltaWindowSize))
	return b.spdyFramer.SerializeWindowUpdate(updateIR)
}

func (b *BufferedFramer) CreateDataFrame(streamID uint32, data []byte, flags byte) []byte {
	dataIR := http2.NewDataIR(streamID, data)
	dataIR.Fin = flags&decoder.FlagEndStream != 0
	return b.spdyFramer.SerializeData(dataIR)
}

func (b *BufferedFramer) CreatePriority(streamID, dependencyID uint32, weight int, exclusive bool) []byte {
	priorityIR := http2.NewPriorityIR(streamID, dependencyID, weight, exclusive)
	return b.spdyFramer.SerializePriority(priorityIR)
}

func (b *BufferedFramer) SerializeFrame(frame http2.FrameIR) []byte {
	return b.spdyFramer.SerializeFrame(frame)
}

func (b *BufferedFramer) UpdateHeaderEncoderTableSize(value uint32) {
	b.spdyFramer.UpdateHeaderEncoderTableSize(value)
}

func (b *BufferedFramer) HeaderEncoderTableSize() uint64 {
	return b.spdyFramer.HeaderEncoderTableSize()
}
