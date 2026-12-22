// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/quic_receive_control_stream.cc in NaiveProxy v154.0.8037.49-5.

package core

import "fmt"

// ControlStreamVisitor dispatches QuicSpdySession virtual methods to
// the active client session. The base session handles SETTINGS itself.
type ControlStreamVisitor interface {
	IsConnected() bool
	onStreamError(QuicErrorCode, string)
	OnHttp3GoAway(id uint64)
	OnSettingsFrame(frame SettingsFrame) bool
	OnPriorityUpdateForRequestStream(streamID uint32, priority HttpStreamPriority) bool
	OnOriginFrame(frame OriginFrame)
	OnAcceptCHFrame(frame AcceptCHFrame)
	OnAcceptCHFrameReceivedViaAlps(frame AcceptCHFrame)
}

type ReceiveControlStream struct {
	*Stream
	settingsFrameReceived bool
	decoder               *HTTPDecoder
	spdySession           ControlStreamVisitor
}

func newReceiveControlStream(pending *pendingStream, spdySession ControlStreamVisitor) *ReceiveControlStream {
	s := &ReceiveControlStream{Stream: newStreamFromPending(pending, true)}
	s.decoder = NewHTTPDecoder(s)
	s.spdySession = spdySession
	s.sequencer.stream = s
	s.sequencer.levelTriggered = true
	return s
}

func (s *ReceiveControlStream) onStreamReset(rstStreamFrame) {
	s.onUnrecoverableError(qHTTPClosedCriticalStream, "RESET_STREAM received for receive control stream")
}

func (s *ReceiveControlStream) OnDataAvailable() {
	var iov []byte
	for !s.ReadingStopped() && s.decoder.ErrorCode() == qNoError {
		iov = s.sequencer.GetReadableRegion()
		if len(iov) == 0 {
			break
		}
		processedBytes := s.decoder.ProcessInput(iov)
		s.sequencer.MarkConsumed(uint64(processedBytes))
		if !s.spdySession.IsConnected() {
			return
		}
	}
}

func (s *ReceiveControlStream) OnError(decoder *HTTPDecoder) {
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
	priority, ok := ParsePriorityFieldValue(frame.PriorityFieldValue)
	if !ok {
		s.spdySession.onStreamError(qInvalidPriorityUpdate, "Invalid PRIORITY_UPDATE frame payload.")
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
		s.spdySession.onStreamError(qHTTPFrameUnexpectedOnControlStream,
			fmt.Sprintf("Invalid frame type %d received on control stream.", int32(frameType)))
		return false
	}
	if s.settingsFrameReceived {
		if frameType == Settings {
			s.spdySession.onStreamError(qHTTPInvalidFrameSequenceOnControlStream,
				"SETTINGS frame can only be received once.")
			return false
		}
		return true
	}
	if frameType == Settings {
		s.settingsFrameReceived = true
		return true
	}
	s.spdySession.onStreamError(qHTTPMissingSettingsFrame,
		fmt.Sprintf("First frame received on control stream is type %d, but it must be SETTINGS.", int32(frameType)))
	return false
}
