// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/quic_receive_control_stream.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"fmt"

	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
)

type ControlStreamVisitor interface {
	OnHttp3GoAway(id uint64)
	OnApplicationState(data []byte)
	OnOriginFrame(frame OriginFrame)
	OnAcceptCHFrame(frame AcceptCHFrame)
	OnAcceptCHFrameReceivedViaAlps(frame AcceptCHFrame)
}

type ReceiveControlStream struct {
	sequencer             qpack.StreamSequencer
	settingsFrameReceived bool
	decoder               *Decoder
	spdySession           *SpdySession
}

func NewReceiveControlStream(pending qpack.StreamSequencer, spdySession *SpdySession) *ReceiveControlStream {
	s := &ReceiveControlStream{sequencer: pending}
	s.decoder = NewDecoder(s)
	s.spdySession = spdySession
	return s
}

func (s *ReceiveControlStream) OnDataAvailable() {
	var iov []byte
	for s.spdySession.IsConnected() && s.decoder.ErrorCode() == NoError {
		iov = s.sequencer.GetReadableRegion()
		if len(iov) == 0 {
			return
		}
		processedBytes := s.decoder.ProcessInput(iov)
		s.sequencer.MarkConsumed(uint64(processedBytes))
		if !s.spdySession.IsConnected() {
			return
		}
	}
}

func (s *ReceiveControlStream) OnError(decoder *Decoder) {
	s.spdySession.onStreamError(decoder.ErrorCode(), decoder.ErrorDetail())
}

func (s *ReceiveControlStream) OnMaxPushIDFrame() bool {
	return s.validateFrameType(MaxPushID)
}

func (s *ReceiveControlStream) OnGoAwayFrame(frame GoAwayFrame) bool {
	if !s.validateFrameType(GoAway) {
		return false
	}
	s.spdySession.OnHttp3GoAway(frame.ID)
	return true
}

func (s *ReceiveControlStream) OnSettingsFrameStart(uint64) bool {
	return s.validateFrameType(Settings)
}

func (s *ReceiveControlStream) OnSettingsFrame(frame SettingsFrame) bool {
	return s.spdySession.OnSettingsFrame(frame)
}

func (s *ReceiveControlStream) OnDataFrameStart(uint64, uint64) bool {
	return s.validateFrameType(Data)
}

func (s *ReceiveControlStream) OnDataFramePayload([]byte) bool { return false }
func (s *ReceiveControlStream) OnDataFrameEnd() bool           { return false }

func (s *ReceiveControlStream) OnHeadersFrameStart(uint64, uint64) bool {
	return s.validateFrameType(Headers)
}

func (s *ReceiveControlStream) OnHeadersFramePayload([]byte) bool { return false }
func (s *ReceiveControlStream) OnHeadersFrameEnd() bool           { return false }

func (s *ReceiveControlStream) OnPriorityUpdateFrameStart(uint64) bool {
	return s.validateFrameType(PriorityUpdateRequestStream)
}

func (s *ReceiveControlStream) OnPriorityUpdateFrame(frame PriorityUpdateFrame) bool {
	priority, ok := core.ParsePriorityFieldValue(frame.PriorityFieldValue)
	if !ok {
		s.spdySession.onStreamError(InvalidPriorityUpdate, "Invalid PRIORITY_UPDATE frame payload.")
		return false
	}
	streamID := uint32(frame.PrioritizedElementID)
	return s.spdySession.OnPriorityUpdateForRequestStream(streamID, priority)
}

func (s *ReceiveControlStream) OnOriginFrameStart(uint64) bool {
	return s.validateFrameType(Origin)
}

func (s *ReceiveControlStream) OnOriginFrame(frame OriginFrame) bool {
	s.spdySession.OnOriginFrame(frame)
	return false
}

func (s *ReceiveControlStream) OnAcceptCHFrameStart(uint64) bool {
	return s.validateFrameType(AcceptCH)
}

func (s *ReceiveControlStream) OnAcceptCHFrame(frame AcceptCHFrame) bool {
	s.spdySession.OnAcceptCHFrame(frame)
	return true
}

func (s *ReceiveControlStream) OnWebTransportStreamFrameType(uint64, uint64) {}

func (s *ReceiveControlStream) OnMetadataFrameStart(uint64, uint64) bool {
	return s.validateFrameType(Metadata)
}

func (s *ReceiveControlStream) OnMetadataFramePayload([]byte) bool { return true }
func (s *ReceiveControlStream) OnMetadataFrameEnd() bool           { return true }

func (s *ReceiveControlStream) OnUnknownFrameStart(frameType FrameType, _, _ uint64) bool {
	// HttpDecoder keeps all 62 bits. ValidateFrameType receives the result
	// of static_cast<HttpFrameType>, whose underlying type is a 32-bit int.
	return s.validateFrameType(FrameType(uint32(frameType)))
}

func (s *ReceiveControlStream) OnUnknownFramePayload([]byte) bool { return true }
func (s *ReceiveControlStream) OnUnknownFrameEnd() bool           { return true }

func (s *ReceiveControlStream) validateFrameType(frameType FrameType) bool {
	if frameType == Data || frameType == Headers || frameType == MaxPushID {
		s.spdySession.onStreamError(HTTPFrameUnexpectedOnControlStream,
			fmt.Sprintf("Invalid frame type %d received on control stream.", int32(frameType)))
		return false
	}
	if s.settingsFrameReceived {
		if frameType == Settings {
			s.spdySession.onStreamError(HTTPInvalidFrameSequenceOnControlStream,
				"SETTINGS frame can only be received once.")
			return false
		}
		return true
	}
	if frameType == Settings {
		s.settingsFrameReceived = true
		return true
	}
	s.spdySession.onStreamError(HTTPMissingSettingsFrame,
		fmt.Sprintf("First frame received on control stream is type %d, but it must be SETTINGS.", int32(frameType)))
	return false
}
