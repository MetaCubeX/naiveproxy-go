// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/quic_spdy_session.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"fmt"
	"io"
	"math"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	http2 "github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
)

type HTTPDatagramSupport uint8

const (
	DatagramNone HTTPDatagramSupport = iota
	DatagramDraft04
	DatagramRFC
	DatagramRFCAndDraft04
)

// ALPS uses a separate HttpDecoder. Its SETTINGS do not satisfy the control
// stream's initial SETTINGS requirement.
type alpsFrameDecoder struct {
	session                      *SpdySession
	errorDetail                  string
	settingsFrameReceivedViaAlps bool
}

func newAlpsFrameDecoder(session *SpdySession) *alpsFrameDecoder {
	return &alpsFrameDecoder{session: session}
}

func (d *alpsFrameDecoder) OnError(*Decoder) {}

func (d *alpsFrameDecoder) OnMaxPushIDFrame() bool {
	d.errorDetail = "MAX_PUSH_ID frame forbidden"
	return false
}

func (d *alpsFrameDecoder) OnGoAwayFrame(GoAwayFrame) bool {
	d.errorDetail = "GOAWAY frame forbidden"
	return false
}

func (d *alpsFrameDecoder) OnSettingsFrameStart(uint64) bool { return true }

func (d *alpsFrameDecoder) OnSettingsFrame(frame SettingsFrame) bool {
	if d.settingsFrameReceivedViaAlps {
		d.errorDetail = "multiple SETTINGS frames"
		return false
	}
	d.settingsFrameReceivedViaAlps = true
	d.errorDetail = d.session.onSettingsFrameViaAlps(frame)
	return d.errorDetail == ""
}

func (d *alpsFrameDecoder) OnDataFrameStart(uint64, uint64) bool {
	d.errorDetail = "DATA frame forbidden"
	return false
}

func (d *alpsFrameDecoder) OnDataFramePayload([]byte) bool { return false }
func (d *alpsFrameDecoder) OnDataFrameEnd() bool           { return false }

func (d *alpsFrameDecoder) OnHeadersFrameStart(uint64, uint64) bool {
	d.errorDetail = "HEADERS frame forbidden"
	return false
}

func (d *alpsFrameDecoder) OnHeadersFramePayload([]byte) bool { return false }
func (d *alpsFrameDecoder) OnHeadersFrameEnd() bool           { return false }

func (d *alpsFrameDecoder) OnPriorityUpdateFrameStart(uint64) bool {
	d.errorDetail = "PRIORITY_UPDATE frame forbidden"
	return false
}

func (d *alpsFrameDecoder) OnPriorityUpdateFrame(PriorityUpdateFrame) bool { return false }
func (d *alpsFrameDecoder) OnAcceptCHFrameStart(uint64) bool               { return true }

func (d *alpsFrameDecoder) OnAcceptCHFrame(frame AcceptCHFrame) bool {
	d.session.OnAcceptCHFrameReceivedViaAlps(frame)
	return true
}

// ORIGIN is peer input. Keep the visitor's continuation result without
// promoting QUICHE_NOTREACHED in the ALPS visitor to a process failure.
func (d *alpsFrameDecoder) OnOriginFrameStart(uint64) bool               { return true }
func (d *alpsFrameDecoder) OnOriginFrame(OriginFrame) bool               { return true }
func (d *alpsFrameDecoder) OnWebTransportStreamFrameType(uint64, uint64) {}

func (d *alpsFrameDecoder) OnMetadataFrameStart(uint64, uint64) bool {
	d.errorDetail = "METADATA frame forbidden"
	return false
}

func (d *alpsFrameDecoder) OnMetadataFramePayload([]byte) bool                 { return false }
func (d *alpsFrameDecoder) OnMetadataFrameEnd() bool                           { return false }
func (d *alpsFrameDecoder) OnUnknownFrameStart(FrameType, uint64, uint64) bool { return true }
func (d *alpsFrameDecoder) OnUnknownFramePayload([]byte) bool                  { return true }
func (d *alpsFrameDecoder) OnUnknownFrameEnd() bool                            { return true }

func (d *alpsFrameDecoder) getErrorDetail() string { return d.errorDetail }

// SpdySession is the IETF client part of QuicSpdySession. The Go caller
// runs all stream callbacks and QPACK operations on the network sequence.
type SpdySession struct {
	WasZeroRTTRejected bool

	Decoder                          *qpack.QpackDecoder
	SettingsReceived                 bool
	HTTPDatagramSupport              HTTPDatagramSupport
	AllowExtendedConnect             bool
	qpackMaximumDynamicTableCapacity uint64
	qpackMaximumBlockedStreams       uint64
	receiveControlStream             *ReceiveControlStream
	MaxInboundHeaderListSize         uint64
	SendControlStream                *SendControlStream
	Encoder                          *qpack.QpackEncoder
	qpackDecoderReceiveStream        *qpack.ReceiveStream
	qpackEncoderReceiveStream        *qpack.ReceiveStream
	QpackEncoderSendStream           *qpack.SendStream
	MaxOutboundHeaderListSize        uint64
	QpackDecoderSendStream           *qpack.SendStream
	GoAwayReceived                   bool
	LastReceivedGoAwayID             uint64
	settings                         SettingsFrame

	ControlStreamVisitor ControlStreamVisitor
	Err                  *ProtocolError
}

func NewSpdySession() *SpdySession {
	return &SpdySession{
		qpackMaximumDynamicTableCapacity: DefaultQpackMaxDynamicTableCapacity,
		qpackMaximumBlockedStreams:       DefaultMaximumBlockedStreams,
		MaxInboundHeaderListSize:         DefaultMaxUncompressedHeaderSize,
		MaxOutboundHeaderListSize:        ^uint64(0),
		settings:                         make(SettingsFrame),
	}
}

// SetMaxInboundHeaderListSize is called before Initialize fills SETTINGS.
func (s *SpdySession) SetMaxInboundHeaderListSize(maxInboundHeaderListSize uint64) {
	s.MaxInboundHeaderListSize = maxInboundHeaderListSize
}

// Initialize is the IETF QUIC branch. No HTTP/2 headers stream is used.
func (s *SpdySession) Initialize(open func(uint64) qpack.StreamWriter, random io.Reader) {
	s.FillSettingsFrame()
	s.Encoder = qpack.NewQpackEncoder(s, qpack.HuffmanEnabled, qpack.CookieCrumblingEnabled)
	s.Decoder = qpack.NewQpackDecoder(s.qpackMaximumDynamicTableCapacity, s.qpackMaximumBlockedStreams, s)
	if open != nil {
		s.MaybeInitializeHttp3UnidirectionalStreams(open, random)
	}
}

func (s *SpdySession) FillSettingsFrame() {
	s.settings[SettingsQpackMaxTableCapacity] = s.qpackMaximumDynamicTableCapacity
	s.settings[SettingsQpackBlockedStreams] = s.qpackMaximumBlockedStreams
	s.settings[SettingsMaxFieldSectionSize] = s.MaxInboundHeaderListSize
	// This client uses IETF QUIC.
	switch s.localHTTPDatagramSupport() {
	case DatagramNone:
	case DatagramDraft04:
		s.settings[SettingsH3DatagramDraft04] = 1
	case DatagramRFC:
		s.settings[SettingsH3Datagram] = 1
	case DatagramRFCAndDraft04:
		s.settings[SettingsH3Datagram] = 1
		s.settings[SettingsH3DatagramDraft04] = 1
	}
	// LocallySupportedWebTransportVersions() is empty in a proxy session.
	if s.AllowExtendedConnect {
		s.settings[SettingsEnableConnectProtocol] = 1
	}
}

func (s *SpdySession) OnDecoderStreamError(errorCode qpack.ErrorCode, errorMessage string) {
	s.CloseConnectionWithDetails(ErrorCode(errorCode), "Decoder stream error: "+errorMessage)
}

func (s *SpdySession) OnEncoderStreamError(errorCode qpack.ErrorCode, errorMessage string) {
	s.CloseConnectionWithDetails(ErrorCode(errorCode), "Encoder stream error: "+errorMessage)
}

func (s *SpdySession) OnPriorityUpdateForRequestStream(streamID uint32, priority core.HttpStreamPriority) bool {
	// The IS_CLIENT branch returns before the server's stream checks.
	return true
}

func (s *SpdySession) OnOriginFrame(frame OriginFrame) {
	if s.ControlStreamVisitor != nil {
		s.ControlStreamVisitor.OnOriginFrame(frame)
	}
}

func (s *SpdySession) OnAcceptCHFrame(frame AcceptCHFrame) {
	if s.ControlStreamVisitor != nil {
		s.ControlStreamVisitor.OnAcceptCHFrame(frame)
	}
}

func (s *SpdySession) WriteHttp3PriorityUpdate(streamID uint32, priority core.HttpStreamPriority) error {
	return s.SendControlStream.WritePriorityUpdate(streamID, priority)
}

func (s *SpdySession) OnHttp3GoAway(id uint64) bool {
	if s.GoAwayReceived && id > s.LastReceivedGoAwayID {
		s.CloseConnectionWithDetails(HTTPGoAwayIDLargerThanPrevious,
			fmt.Sprintf("GOAWAY received with ID %d greater than previously received ID %d", id, s.LastReceivedGoAwayID))
		return false
	}
	s.LastReceivedGoAwayID = id
	s.GoAwayReceived = true
	streamID := uint32(id)
	// The last accepted stream must be client-initiated and bidirectional.
	if streamID&2 != 0 || streamID&1 != 0 {
		s.CloseConnectionWithDetails(HTTPGoAwayInvalidStreamID, "GOAWAY with invalid stream ID")
		return false
	}
	if s.ControlStreamVisitor != nil {
		s.ControlStreamVisitor.OnHttp3GoAway(id)
	}
	return true
}

func (s *SpdySession) SendInitialData() error {
	// All three static streams have IDs before CryptoConnect. As on the
	// connection, nested flushers defer delivery until the outer scope ends.
	flush := s.SendControlStream.writer.ScopedPacketFlusher()
	defer flush()
	// SendInitialDataAfterSettings is empty on the proxy client.
	return s.SendControlStream.MaybeSendSettingsFrame()
}

func (s *SpdySession) ResumeApplicationState(cachedState []byte) bool {
	out := make(SettingsFrame)
	if !DecodeSettings(cachedState, out) {
		return false
	}
	for id, value := range out {
		s.onSetting(id, value)
	}
	return true
}

func (s *SpdySession) OnAlpsData(alpsData []byte) string {
	alpsDecoder := newAlpsFrameDecoder(s)
	decoder := NewDecoder(alpsDecoder)
	decoder.ProcessInput(alpsData)
	if alpsDecoder.getErrorDetail() != "" {
		return alpsDecoder.getErrorDetail()
	}
	if decoder.ErrorCode() != NoError {
		return decoder.ErrorDetail()
	}
	if !decoder.AtFrameBoundary() {
		return "incomplete HTTP/3 frame"
	}
	return ""
}

func (s *SpdySession) OnAcceptCHFrameReceivedViaAlps(frame AcceptCHFrame) {
	if s.ControlStreamVisitor != nil {
		s.ControlStreamVisitor.OnAcceptCHFrameReceivedViaAlps(frame)
	}
}

func (s *SpdySession) onSettingsFrame(frame SettingsFrame) bool {
	// QUICHE iterates the hash table here. Only HttpEncoder sorts settings.
	for id, value := range frame {
		if !s.onSetting(id, value) {
			return false
		}
	}
	s.SettingsReceived = true
	return true
}

func (s *SpdySession) onSettingsFrameViaAlps(frame SettingsFrame) string {
	for id, value := range frame {
		if !s.onSetting(id, value) {
			return "error parsing setting"
		}
	}
	return ""
}

func (s *SpdySession) verifySettingIsZeroOrOne(id, value uint64) bool {
	if value == 0 || value == 1 {
		return true
	}
	errorDetails := fmt.Sprintf("Received %s with invalid value %d", h3SettingsToString(id), value)
	s.CloseConnectionWithDetails(HTTPInvalidSettingValue, errorDetails)
	return false
}

func (s *SpdySession) onSetting(id, value uint64) bool {
	switch id {
	case SettingsQpackMaxTableCapacity:
		if !s.Encoder.SetMaximumDynamicTableCapacity(value) {
			details := fmt.Sprintf("Server sent an SETTINGS_QPACK_MAX_TABLE_CAPACITY: %d while current value is: %d", value, s.Encoder.MaximumDynamicTableCapacity())
			if s.WasZeroRTTRejected {
				s.CloseConnectionWithDetails(HTTPZeroRTTRejectionSettingsMismatch, "Server rejected 0-RTT, aborting because "+details)
			} else {
				s.CloseConnectionWithDetails(HTTPZeroRTTResumptionSettingsMismatch, details)
			}
			return false
		}
		capacity := value
		if capacity > s.qpackMaximumDynamicTableCapacity {
			capacity = s.qpackMaximumDynamicTableCapacity
		}
		s.Encoder.SetDynamicTableCapacity(capacity)
	case SettingsMaxFieldSectionSize:
		if s.MaxOutboundHeaderListSize != ^uint64(0) && s.MaxOutboundHeaderListSize > value {
			details := fmt.Sprintf("Server sent an SETTINGS_MAX_FIELD_SECTION_SIZE: %d which reduces current value: %d", value, s.MaxOutboundHeaderListSize)
			if s.WasZeroRTTRejected {
				s.CloseConnectionWithDetails(HTTPZeroRTTRejectionSettingsMismatch, "Server rejected 0-RTT, aborting because "+details)
			} else {
				s.CloseConnectionWithDetails(HTTPZeroRTTResumptionSettingsMismatch, details)
			}
			return false
		}
		s.MaxOutboundHeaderListSize = value
	case SettingsQpackBlockedStreams:
		if !s.Encoder.SetMaximumBlockedStreams(value) {
			details := fmt.Sprintf("Server sent an SETTINGS_QPACK_BLOCKED_STREAMS: %d which reduces current value: %d", value, s.Encoder.MaximumBlockedStreams())
			if s.WasZeroRTTRejected {
				s.CloseConnectionWithDetails(HTTPZeroRTTRejectionSettingsMismatch, "Server rejected 0-RTT, aborting because "+details)
			} else {
				s.CloseConnectionWithDetails(HTTPZeroRTTResumptionSettingsMismatch, details)
			}
			return false
		}
	case SettingsEnableConnectProtocol:
		if !s.verifySettingIsZeroOrOne(id, value) {
			return false
		}
		s.AllowExtendedConnect = value != 0
	case uint64(http2.EnablePush), uint64(http2.MaxConcurrentStreams),
		uint64(http2.InitialWindowSize), uint64(http2.MaxFrameSize):
		s.CloseConnectionWithDetails(HTTPReceiveSpdySetting,
			fmt.Sprintf("received HTTP/2 specific setting in HTTP/3 session: %d", id))
		return false
	case SettingsH3DatagramDraft04:
		localHTTPDatagramSupport := s.localHTTPDatagramSupport()
		if localHTTPDatagramSupport != DatagramDraft04 && localHTTPDatagramSupport != DatagramRFCAndDraft04 {
			break
		}
		if !s.verifySettingIsZeroOrOne(id, value) {
			return false
		}
		// RFC 9297 wins regardless of SETTINGS iteration order.
		if value != 0 && s.HTTPDatagramSupport != DatagramRFC {
			s.HTTPDatagramSupport = DatagramDraft04
		}
	case SettingsH3Datagram:
		localHTTPDatagramSupport := s.localHTTPDatagramSupport()
		if localHTTPDatagramSupport != DatagramRFC && localHTTPDatagramSupport != DatagramRFCAndDraft04 {
			break
		}
		if !s.verifySettingIsZeroOrOne(id, value) {
			return false
		}
		if value != 0 {
			s.HTTPDatagramSupport = DatagramRFC
		}
	case SettingsWebTransDraft00, SettingsWebTransMaxSessionsDraft07:
		// WillNegotiateWebTransport() is false on this client.
		break
	}
	return true
}

// QuicSession::OnStreamError (quic/core/quic_session.cc) uses the
// same SEND_CONNECTION_CLOSE_PACKET behavior as CloseConnectionWithDetails.
// The transport closes after returning from the decoder callback.
func (s *SpdySession) onStreamError(code ErrorCode, details string) {
	s.CloseConnectionWithDetails(code, details)
}

func (s *SpdySession) CloseConnectionWithDetails(code ErrorCode, detail string) {
	if !s.IsConnected() {
		return
	}
	s.Err = &ProtocolError{code, detail}
	s.cancelStreamCallbacks()
}

func (s *SpdySession) IsConnected() bool { return s.Err == nil }

// ReceiveStream processes contiguous regions when its QUIC sequencer
// reports that data is available.
type ReceiveStream interface {
	OnDataAvailable()
}

// This is the stream-type switch in ProcessReadUnidirectionalPendingStream.
// core/quic_spdy_session.go owns the prefix read, ActivateStream and the
// STOP_SENDING fallback for a nil result without a connection error.
func (s *SpdySession) ProcessReadUnidirectionalPendingStream(streamType uint64, pending qpack.StreamSequencer) ReceiveStream {
	switch streamType {
	case ControlStream:
		if s.receiveControlStream != nil {
			s.closeConnectionOnDuplicateHttp3UnidirectionalStreams("Control")
			return nil
		}
		s.receiveControlStream = NewReceiveControlStream(pending, s)
		return s.receiveControlStream
	case ServerPushStream:
		s.CloseConnectionWithDetails(HTTPReceiveServerPush, "Received server push stream")
		return nil
	case QpackEncoderStream:
		if s.qpackEncoderReceiveStream != nil {
			s.closeConnectionOnDuplicateHttp3UnidirectionalStreams("QPACK encoder")
			return nil
		}
		s.qpackEncoderReceiveStream = qpack.NewReceiveStream(pending, s, s.Decoder.EncoderStreamReceiver())
		return s.qpackEncoderReceiveStream
	case QpackDecoderStream:
		if s.qpackDecoderReceiveStream != nil {
			s.closeConnectionOnDuplicateHttp3UnidirectionalStreams("QPACK decoder")
			return nil
		}
		s.qpackDecoderReceiveStream = qpack.NewReceiveStream(pending, s, s.Encoder.DecoderStreamReceiver())
		return s.qpackDecoderReceiveStream
	}
	return nil
}

// open checks CanOpenNextOutgoingUnidirectionalStream and activates
// the next stream ID. A nil writer leaves that stream uninitialized.
func (s *SpdySession) MaybeInitializeHttp3UnidirectionalStreams(open func(uint64) qpack.StreamWriter, random io.Reader) {
	if s.SendControlStream == nil {
		if sendControl := open(ControlStream); sendControl != nil {
			s.SendControlStream = NewSendControlStream(sendControl, s.settings, random)
		}
	}
	if s.qpackMaximumDynamicTableCapacity == 0 {
		return
	}
	if s.QpackDecoderSendStream == nil {
		if decoderSend := open(QpackDecoderStream); decoderSend != nil {
			s.QpackDecoderSendStream = qpack.NewSendStream(decoderSend, QpackDecoderStream)
			s.Decoder.SetStreamSenderDelegate(s.QpackDecoderSendStream)
		}
	}
	if s.QpackEncoderSendStream == nil {
		if encoderSend := open(QpackEncoderStream); encoderSend != nil {
			s.QpackEncoderSendStream = qpack.NewSendStream(encoderSend, QpackEncoderStream)
			s.Encoder.SetStreamSenderDelegate(s.QpackEncoderSendStream)
		}
	}
}

func (s *SpdySession) MaybeBundleOpportunistically() {
	if s.Decoder != nil {
		s.Decoder.FlushDecoderStream()
	}
}

func (s *SpdySession) closeConnectionOnDuplicateHttp3UnidirectionalStreams(streamType string) {
	s.CloseConnectionWithDetails(HTTPDuplicateUnidirectionalStream, streamType+" stream is received twice.")
}

func (s *SpdySession) localHTTPDatagramSupport() HTTPDatagramSupport { return DatagramRFC }

func (s *SpdySession) OnDatagramReceived(datagram []byte, getActiveStream func(uint64) *SpdyStream) {
	if !s.SupportsH3Datagram() {
		return
	}
	reader := common.NewDataReader(datagram)
	var streamID uint64
	if !reader.ReadVarInt62(&streamID) {
		return
	}
	const httpDatagramStreamIDDivisor = 4
	if streamID > math.MaxUint32/httpDatagramStreamIDDivisor {
		s.CloseConnectionWithDetails(HTTPFrameError,
			fmt.Sprintf("Received HTTP Datagram with invalid quarter stream ID %d", streamID))
		return
	}
	streamID *= httpDatagramStreamIDDivisor
	stream := getActiveStream(streamID)
	if stream == nil {
		return
	}
	stream.onDatagramReceived(&reader)
}

func (s *SpdySession) SupportsH3Datagram() bool { return s.HTTPDatagramSupport != DatagramNone }

// QuicConnection::TearDownLocalConnectionState closes streams synchronously.
// The Go packet loop closes them after the decoder returns. Detach the
// control visitor and blocked QPACK observers before it reads another frame
// or instruction from the same input.
func (s *SpdySession) cancelStreamCallbacks() {
	s.ControlStreamVisitor = nil
	if s.Decoder != nil {
		s.Decoder.Close()
	}
}

// Close releases stream references after all requests close.
func (s *SpdySession) Close() {
	s.cancelStreamCallbacks()
	s.Decoder, s.Encoder = nil, nil
	s.receiveControlStream, s.SendControlStream = nil, nil
	s.qpackDecoderReceiveStream, s.qpackEncoderReceiveStream = nil, nil
	s.QpackDecoderSendStream, s.QpackEncoderSendStream = nil, nil
}
