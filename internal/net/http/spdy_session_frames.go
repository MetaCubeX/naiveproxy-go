// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_session.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"fmt"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/base"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

func (s *spdySession) sendInitialData() {
	settingsMap := make(wire.SettingsMap)
	for settingID, value := range s.initialSettings {
		if !isSpdySettingAtDefaultInitialValue(settingID, value) {
			settingsMap[settingID] = value
		}
	}
	// Naive uses HttpNetworkSessionParams' disabled SETTINGS grease.
	settingsFrame := s.bufferedSpdyFramer.CreateSettings(settingsMap)
	var windowUpdateFrame []byte
	sendWindowUpdate := s.sessionMaxRecvWindowSize > s.sessionRecvWindowSize
	if sendWindowUpdate {
		deltaWindowSize := s.sessionMaxRecvWindowSize - s.sessionRecvWindowSize
		s.sessionRecvWindowSize += deltaWindowSize
		s.lastRecvWindowUpdate = base.TimeTicksNow()
		s.sessionUnackedRecvWindowBytes += deltaWindowSize
		windowUpdateFrame = s.bufferedSpdyFramer.CreateWindowUpdate(wire.SessionFlowControlStreamID, uint32(s.sessionUnackedRecvWindowBytes))
		s.sessionUnackedRecvWindowBytes = 0
	}
	initialFrameSize := len(wire.ConnectionHeaderPrefix) + len(settingsFrame)
	if sendWindowUpdate {
		initialFrameSize += len(windowUpdateFrame)
	}
	initialFrame := make([]byte, 0, initialFrameSize)
	initialFrame = append(initialFrame, wire.ConnectionHeaderPrefix...)
	initialFrame = append(initialFrame, settingsFrame...)
	if sendWindowUpdate {
		initialFrame = append(initialFrame, windowUpdateFrame...)
	}
	base.Check(len(initialFrame) == initialFrameSize, "incorrect HTTP/2 preface size")
	s.enqueueSessionWrite(netbase.Highest, decoder.Settings, initialFrame)
}

func (s *spdySession) handleSetting(id decoder.SettingsParameter, value uint32) {
	switch id {
	case decoder.HeaderTableSize:
		s.bufferedSpdyFramer.UpdateHeaderEncoderTableSize(value)
	case decoder.MaxConcurrentStreams:
		if value > maxConcurrentStreamLimit {
			value = maxConcurrentStreamLimit
		}
		s.maxConcurrentStreams = int(value)
		s.processPendingStreamRequests()
	case decoder.InitialWindowSize:
		if value > decoder.MaximumWindowSize {
			return
		}
		delta := int(value) - s.streamInitialSendWindowSize
		s.streamInitialSendWindowSize = int(value)
		s.updateStreamsSendWindowSize(delta)
	case wire.EnableConnectProtocol:
		if (value != 0 && value != 1) || (s.supportWebsocket && value == 0) {
			s.doDrainSession(netbase.ERR_HTTP2_PROTOCOL_ERROR, "Invalid value for spdy::SETTINGS_ENABLE_CONNECT_PROTOCOL.")
			return
		}
		if value == 1 {
			s.supportWebsocket = true
		}
	case wire.DeprecateHTTP2Priorities:
		if value != 0 && value != 1 {
			s.doDrainSession(netbase.ERR_HTTP2_PROTOCOL_ERROR, "Invalid value for spdy::SETTINGS_DEPRECATE_HTTP2_PRIORITIES.")
			return
		}
		if s.settingsFrameReceived {
			if (value == 1) != s.deprecateHTTP2Priorities {
				s.doDrainSession(netbase.ERR_HTTP2_PROTOCOL_ERROR, "spdy::SETTINGS_DEPRECATE_HTTP2_PRIORITIES value changed after first SETTINGS frame.")
				return
			}
		} else {
			if value == 1 {
				s.deprecateHTTP2Priorities = true
			}
		}
	}
}

func (s *spdySession) updateStreamsSendWindowSize(delta int) {
	for _, st := range s.activeInOrder() {
		if !st.adjustSendWindowSize(delta) {
			s.doDrainSession(netbase.ERR_HTTP2_FLOW_CONTROL_ERROR, fmt.Sprintf("New spdy::SETTINGS_INITIAL_WINDOW_SIZE value overflows flow control window of stream %d.", st.streamID))
			return
		}
	}
	for st := range s.createdStreams {
		if !st.adjustSendWindowSize(delta) {
			s.doDrainSession(netbase.ERR_HTTP2_FLOW_CONTROL_ERROR, fmt.Sprintf("New spdy::SETTINGS_INITIAL_WINDOW_SIZE value overflows flow control window of stream %d.", st.streamID))
			return
		}
	}
}

func (s *spdySession) maybeSendPrefacePing() {
	if s.pingInFlight || s.checkPingStatusTimer != nil {
		return
	}
	if s.timeFunc().After(s.lastReadTime.Add(connectionAtRiskOfLossTime)) {
		s.writePingFrame(s.nextPingID, false)
	}
}

func (s *spdySession) sendWindowUpdateFrame(streamID, deltaWindowSize uint32, priority netbase.RequestPriority) {
	stream := s.activeStreams[streamID]
	if stream != nil {
		base.Check(stream.streamID == streamID, "WINDOW_UPDATE for wrong SpdyStream")
	} else {
		base.Check(streamID == wire.SessionFlowControlStreamID, "WINDOW_UPDATE for inactive SpdyStream")
	}
	windowUpdateFrame := s.bufferedSpdyFramer.CreateWindowUpdate(streamID, deltaWindowSize)
	s.enqueueSessionWrite(priority, decoder.WindowUpdate, windowUpdateFrame)
}

func (s *spdySession) writePingFrame(id uint64, ack bool) {
	pingFrame := s.bufferedSpdyFramer.CreatePingFrame(id, ack)
	s.enqueueSessionWrite(netbase.Highest, decoder.Ping, pingFrame)
	if !ack && s.availabilityState != draining {
		s.pingInFlight = true
		s.nextPingID++
		s.planToCheckPingStatus()
	}
}

func (s *spdySession) planToCheckPingStatus() {
	if s.checkPingStatusTimer != nil {
		return
	}
	lastCheckTime := s.timeFunc()
	// Cancel the handle on drain in place of the session's weak pointer.
	s.checkPingStatusTimer = s.runner.PostCancelableDelayedTask(func() { s.checkPingStatus(lastCheckTime) }, hungInterval)
}

func (s *spdySession) checkPingStatus(lastCheckTime time.Time) {
	base.Check(!s.inIOLoop, "SpdySession ping timer during I/O")
	if !s.pingInFlight || s.availabilityState == draining {
		s.checkPingStatusTimer = nil
		return
	}
	now := s.timeFunc()
	if now.After(s.lastReadTime.Add(hungInterval)) || s.lastReadTime.Before(lastCheckTime) {
		s.checkPingStatusTimer = nil
		s.doDrainSession(netbase.ERR_HTTP2_PING_FAILED, "Failed ping.")
		return
	}
	delay := s.lastReadTime.Add(hungInterval).Sub(now)
	s.checkPingStatusTimer = s.runner.PostCancelableDelayedTask(func() { s.checkPingStatus(now) }, delay)
}

// The BufferedFramer callbacks run synchronously in doReadComplete.
func (s *spdySession) OnError(code wire.SpdyFramerError) {
	base.Check(s.inIOLoop, "SpdySession.OnError outside I/O loop")
	description := fmt.Sprintf("Framer error: %d (%s).", code, code.Error())
	s.doDrainSession(mapFramerErrorToNetError(code), description)
}

func (s *spdySession) OnStreamError(id uint32, _ string) {
	base.Check(s.inIOLoop, "SpdySession.OnStreamError outside I/O loop")
	st := s.activeStreams[id]
	if st == nil {
		s.enqueueResetStreamFrame(id, netbase.Idle, decoder.ProtocolError)
		return
	}
	s.resetStreamIterator(st, netbase.ERR_HTTP2_PROTOCOL_ERROR)
}

func (s *spdySession) OnPing(id uint64, ack bool) {
	base.Check(s.inIOLoop, "SpdySession.OnPing outside I/O loop")
	if !ack {
		s.writePingFrame(id, true)
		return
	}
	if !s.pingInFlight {
		s.doDrainSession(netbase.ERR_HTTP2_PROTOCOL_ERROR, "Unexpected PING ACK.")
		return
	}
	s.pingInFlight = false
}

func (s *spdySession) OnRstStream(id uint32, code decoder.ErrorCode) {
	base.Check(s.inIOLoop, "SpdySession.OnRstStream outside I/O loop")
	st := s.activeStreams[id]
	if st == nil {
		return
	}
	base.Check(st.streamID == id, "RST_STREAM for wrong SpdyStream")
	if st.isRemoteClosed() {
		if code == decoder.NoError {
			s.closeActiveStreamIterator(st, nil)
			return
		}
		if code == decoder.Cancel || code == decoder.StreamClosed {
			if statusIt := st.responseHeaders.Find(wire.HTTP2StatusHeader); statusIt != nil {
				if status, valid := base.StringToInt(statusIt.Value()); valid && status >= 300 {
					s.closeActiveStreamIterator(st, nil)
					return
				}
			}
		}
	}
	if code == decoder.NoError {
		s.closeActiveStreamIterator(st, netbase.ERR_HTTP2_RST_STREAM_NO_ERROR_RECEIVED)
	} else if code == decoder.RefusedStream {
		s.closeActiveStreamIterator(st, netbase.ERR_HTTP2_SERVER_REFUSED_STREAM)
	} else if code == decoder.HTTP11Required {
		s.doDrainSession(netbase.ERR_HTTP_1_1_REQUIRED, "HTTP_1_1_REQUIRED for stream.")
	} else {
		s.closeActiveStreamIterator(st, netbase.ERR_HTTP2_PROTOCOL_ERROR)
	}
}

func (s *spdySession) OnGoAway(last uint32, code decoder.ErrorCode, _ string) {
	base.Check(s.inIOLoop, "SpdySession.OnGoAway outside I/O loop")
	var netError netbase.NetError
	if code == decoder.HTTP11Required {
		netError = netbase.ERR_HTTP_1_1_REQUIRED
	} else if code == decoder.NoError {
		netError = netbase.ERR_HTTP2_SERVER_REFUSED_STREAM
	} else {
		netError = netbase.ERR_HTTP2_PROTOCOL_ERROR
	}
	s.makeUnavailable(netError)
	if netError == netbase.ERR_HTTP_1_1_REQUIRED {
		s.doDrainSession(netError, "HTTP_1_1_REQUIRED for stream.")
	} else {
		s.startGoingAway(last, netError)
	}
	s.maybeFinishGoingAway()
}

// A SpdyProxyClientSocket reports zero total received bytes. Its tunnel
// does not expose SpdyHttpStream's byte counts or compressed-frame visitor.
func (s *spdySession) OnDataFrameHeader(streamID uint32, _ int, _ bool) {
	base.Check(s.inIOLoop, "SpdySession.OnDataFrameHeader outside I/O loop")
	stream := s.activeStreams[streamID]
	if stream == nil {
		return
	}
	base.Check(stream.streamID == streamID, "DATA header for wrong SpdyStream")
}

func (s *spdySession) OnStreamFrameData(streamID uint32, data []byte) {
	base.Check(s.inIOLoop, "SpdySession.OnStreamFrameData outside I/O loop")
	var buffer *spdy.Buffer
	if data != nil {
		base.Check(len(data) <= readBufferSize, "DATA exceeds SpdySession read buffer")
		buffer = spdy.NewBuffer(data)
		s.decreaseRecvWindowSize(len(data))
		buffer.AddConsumeCallback(s.onReadBufferConsumed)
	}
	stream := s.activeStreams[streamID]
	if stream == nil {
		if buffer != nil {
			buffer.Discard()
		}
		return
	}
	base.Check(stream.streamID == streamID, "DATA for wrong SpdyStream")
	stream.onDataReceived(buffer)
}

func (s *spdySession) OnStreamEnd(id uint32) {
	base.Check(s.inIOLoop, "SpdySession.OnStreamEnd outside I/O loop")
	stream := s.activeStreams[id]
	if stream == nil {
		return
	}
	base.Check(stream.streamID == id, "END_STREAM for wrong SpdyStream")
	stream.onDataReceived(nil)
}

func (s *spdySession) OnStreamPadding(id uint32, n int) {
	base.Check(s.inIOLoop, "SpdySession.OnStreamPadding outside I/O loop")
	s.decreaseRecvWindowSize(n)
	s.increaseRecvWindowSize(n)
	stream := s.activeStreams[id]
	if stream == nil {
		return
	}
	stream.onPaddingConsumed(n)
}

func (s *spdySession) OnSettings() {
	base.Check(s.inIOLoop, "SpdySession.OnSettings outside I/O loop")
	settingsIR := wire.NewSettingsIR()
	settingsIR.IsAck = true
	frame := s.bufferedSpdyFramer.SerializeFrame(settingsIR)
	s.enqueueSessionWrite(netbase.Highest, decoder.Settings, frame)
}

func (s *spdySession) OnSettingsAck() {
	base.Check(s.inIOLoop, "SpdySession.OnSettingsAck outside I/O loop")
}

func (s *spdySession) OnSetting(id decoder.SettingsParameter, value uint32) {
	base.Check(s.inIOLoop, "SpdySession.OnSetting outside I/O loop")
	s.handleSetting(id, value)
}

func (s *spdySession) OnSettingsEnd() { s.settingsFrameReceived = true }

func (s *spdySession) OnWindowUpdate(streamID uint32, deltaWindowSize int) {
	base.Check(s.inIOLoop, "SpdySession.OnWindowUpdate outside I/O loop")
	if streamID == wire.SessionFlowControlStreamID {
		if deltaWindowSize < 1 {
			s.doDrainSession(netbase.ERR_HTTP2_PROTOCOL_ERROR,
				"Received WINDOW_UPDATE with an invalid delta_window_size "+base.NumberToString(deltaWindowSize))
			return
		}
		s.increaseSendWindowSize(deltaWindowSize)
	} else {
		stream := s.activeStreams[streamID]
		if stream == nil {
			return
		}
		base.Check(stream.streamID == streamID, "WINDOW_UPDATE for wrong SpdyStream")
		if deltaWindowSize < 1 {
			s.resetStreamIterator(stream, netbase.ERR_HTTP2_FLOW_CONTROL_ERROR)
			return
		}
		stream.increaseSendWindowSize(deltaWindowSize)
	}
}

func (s *spdySession) OnPushPromise(uint32, uint32, *common.HttpHeaderBlock) {
	base.Check(s.inIOLoop, "SpdySession.OnPushPromise outside I/O loop")
	s.doDrainSession(netbase.ERR_HTTP2_PROTOCOL_ERROR, "PUSH_PROMISE received")
}

func (s *spdySession) OnHeaders(streamID uint32, _ bool, _ int, _ uint32, _, _ bool, headers *common.HttpHeaderBlock, _ time.Time) {
	base.Check(s.inIOLoop, "SpdySession.OnHeaders outside I/O loop")
	stream := s.activeStreams[streamID]
	if stream == nil {
		return
	}
	base.Check(stream.streamID == streamID, "HEADERS for wrong SpdyStream")
	stream.onHeadersReceived(headers)
}

// Proxy tunnels never select a different peer from alternative services.
// The decoder still validates the complete ALTSVC wire format.
func (s *spdySession) OnAltSvc(uint32, string, []wire.AlternativeService) {}

func (s *spdySession) OnUnknownFrame(id uint32, _ decoder.FrameType) bool {
	if id%2 == 1 {
		return id <= s.streamHiWaterMark
	}
	return id == 0
}

func (s *spdySession) onWriteBufferConsumed(framePayloadSize, consumeSize int, consumeSource spdy.ConsumeSource) {
	if consumeSource == spdy.Discard {
		remainingPayloadBytes := consumeSize
		if remainingPayloadBytes > framePayloadSize {
			remainingPayloadBytes = framePayloadSize
		}
		s.increaseSendWindowSize(remainingPayloadBytes)
	}
}

func (s *spdySession) increaseSendWindowSize(deltaWindowSize int) {
	maxDeltaWindowSize := decoder.MaximumWindowSize - s.sessionSendWindowSize
	if deltaWindowSize > maxDeltaWindowSize {
		s.doDrainSession(netbase.ERR_HTTP2_PROTOCOL_ERROR, base.StrCat([]string{
			"Received WINDOW_UPDATE [delta: ", base.NumberToString(deltaWindowSize),
			"] for session overflows session_send_window_size_ [current: ",
			base.NumberToString(s.sessionSendWindowSize), "]",
		}))
		return
	}
	s.sessionSendWindowSize += deltaWindowSize
	s.resumeSendStalledStreams()
}

func (s *spdySession) decreaseSendWindowSize(deltaWindowSize int) {
	s.sessionSendWindowSize -= deltaWindowSize
}

func (s *spdySession) onReadBufferConsumed(consumeSize int, _ spdy.ConsumeSource) {
	// A closed proxy stream can still deliver buffered DATA. Once the
	// read pump has detached its framer, the C++ weak callback is gone.
	if s.bufferedSpdyFramer == nil {
		return
	}
	s.increaseRecvWindowSize(consumeSize)
}

func (s *spdySession) increaseRecvWindowSize(deltaWindowSize int) {
	s.sessionRecvWindowSize += deltaWindowSize
	s.sessionUnackedRecvWindowBytes += deltaWindowSize
	elapsed := base.TimeTicksNow().Sub(s.lastRecvWindowUpdate)
	if s.sessionUnackedRecvWindowBytes > s.sessionMaxRecvWindowSize/2 || elapsed >= timeToBufferSmallWindowUpdates {
		s.lastRecvWindowUpdate = base.TimeTicksNow()
		s.sendWindowUpdateFrame(wire.SessionFlowControlStreamID, uint32(s.sessionUnackedRecvWindowBytes), netbase.Highest)
		s.sessionUnackedRecvWindowBytes = 0
	}
}

func (s *spdySession) decreaseRecvWindowSize(deltaWindowSize int) {
	base.Check(s.inIOLoop, "SpdySession.decreaseRecvWindowSize outside I/O loop")
	receivingWindowSize := s.sessionRecvWindowSize - s.sessionUnackedRecvWindowBytes
	if deltaWindowSize > receivingWindowSize {
		s.doDrainSession(netbase.ERR_HTTP2_FLOW_CONTROL_ERROR, base.StrCat([]string{
			"delta_window_size is ", base.NumberToString(deltaWindowSize),
			" in DecreaseRecvWindowSize, which is larger than the receive window size of ",
			base.NumberToString(receivingWindowSize),
		}))
		return
	}
	s.sessionRecvWindowSize -= deltaWindowSize
}

// The queue stores IDs. A stream-level WINDOW_UPDATE may unstall the
// stream before the next connection-level update pops its original ID.
func (s *spdySession) queueSendStalledStream(stream *spdyStream) {
	priority := stream.priority
	base.Check(priority >= netbase.MinimumPriority, "invalid stalled SpdyStream priority")
	base.Check(priority <= netbase.MaximumPriority, "invalid stalled SpdyStream priority")
	s.streamSendUnstallQueue[priority].PushBack(stream.streamID)
}

func (s *spdySession) resumeSendStalledStreams() {
	var streamsToRequeue base.CircularDeque[*spdyStream]
	for !s.isSendStalled() {
		streamID := s.popStreamToPossiblyResume()
		if streamID == 0 {
			break
		}
		if stream := s.activeStreams[streamID]; stream != nil {
			if stream.possiblyResumeIfSendStalled() == requeue {
				streamsToRequeue.PushBack(stream)
			}
		}
	}
	for !streamsToRequeue.Empty() {
		stream := streamsToRequeue.Front()
		streamsToRequeue.PopFront()
		s.queueSendStalledStream(stream)
	}
}

func (s *spdySession) popStreamToPossiblyResume() uint32 {
	for i := netbase.MaximumPriority; i >= netbase.MinimumPriority; i-- {
		queue := &s.streamSendUnstallQueue[i]
		if !queue.Empty() {
			streamID := queue.Front()
			queue.PopFront()
			return streamID
		}
	}
	return 0
}
