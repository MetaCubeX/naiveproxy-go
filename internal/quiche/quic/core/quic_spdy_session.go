// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/{quic_spdy_session,quic_spdy_client_session_base}.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"fmt"
	"math"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	http2 "github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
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

func (d *alpsFrameDecoder) OnError(*HTTPDecoder) {}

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
	d.session.ControlStreamVisitor.OnAcceptCHFrameReceivedViaAlps(frame)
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
	*Session
	cryptoStream interface{ SetServerApplicationStateForResumption([]byte) }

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
	qpackDecoderReceiveStream        *qpackReceiveStream
	qpackEncoderReceiveStream        *qpackReceiveStream
	QpackEncoderSendStream           *qpackSendStream
	MaxOutboundHeaderListSize        uint64
	QpackDecoderSendStream           *qpackSendStream
	settings                         SettingsFrame

	ControlStreamVisitor ControlStreamVisitor
}

func NewSpdySession(session *Session) *SpdySession {
	s := &SpdySession{
		cryptoStream:                     &session.cryptoStream,
		Session:                          session,
		qpackMaximumDynamicTableCapacity: DefaultQpackMaxDynamicTableCapacity,
		qpackMaximumBlockedStreams:       DefaultMaximumBlockedStreams,
		MaxInboundHeaderListSize:         DefaultMaxUncompressedHeaderSize,
		MaxOutboundHeaderListSize:        ^uint64(0),
		settings:                         make(SettingsFrame),
	}
	s.ControlStreamVisitor = s
	return s
}

// SetMaxInboundHeaderListSize is called before Initialize fills SETTINGS.
func (s *SpdySession) SetMaxInboundHeaderListSize(maxInboundHeaderListSize uint64) {
	s.MaxInboundHeaderListSize = maxInboundHeaderListSize
}

// Initialize is the IETF QUIC branch. No HTTP/2 headers stream is used.
func (s *SpdySession) Initialize() error {
	if err := s.Session.Initialize(s); err != nil {
		return err
	}
	s.FillSettingsFrame()
	s.Encoder = qpack.NewQpackEncoder(s, qpack.HuffmanEnabled, qpack.CookieCrumblingEnabled)
	s.Decoder = qpack.NewQpackDecoder(s.qpackMaximumDynamicTableCapacity, s.qpackMaximumBlockedStreams, s)
	s.MaybeInitializeHttp3UnidirectionalStreams()
	return nil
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
	s.CloseConnectionWithDetails(QuicErrorCode(errorCode), "Decoder stream error: "+errorMessage)
}

func (s *SpdySession) OnEncoderStreamError(errorCode qpack.ErrorCode, errorMessage string) {
	s.CloseConnectionWithDetails(QuicErrorCode(errorCode), "Encoder stream error: "+errorMessage)
}

func (s *SpdySession) OnPriorityUpdateForRequestStream(streamID uint32, priority HttpStreamPriority) bool {
	// The IS_CLIENT branch returns before the server's stream checks.
	return true
}

func (s *SpdySession) OnOriginFrame(OriginFrame)     {}
func (s *SpdySession) OnAcceptCHFrame(AcceptCHFrame) {}

func (s *SpdySession) WriteHttp3PriorityUpdate(streamID uint32, priority HttpStreamPriority) {
	if err := s.SendControlStream.WritePriorityUpdate(streamID, priority); err != nil {
		s.closeWithError(err, silentClose)
	}
}

// GoAwayReceived follows the HTTP/3 branch of QuicSpdySession. ID zero
// is valid and rejects every client-initiated request stream.
func (s *Session) GoAwayReceived() bool { return s.lastReceivedHTTP3GoAwayID != nil }

func (s *SpdySession) OnHttp3GoAway(id uint64) {
	if s.GoAwayReceived() && id > *s.lastReceivedHTTP3GoAwayID {
		s.CloseConnectionWithDetails(qHTTPGoawayIDLargerThanPrevious,
			fmt.Sprintf("GOAWAY received with ID %d greater than previously received ID %d", id, *s.lastReceivedHTTP3GoAwayID))
		return
	}
	s.lastReceivedHTTP3GoAwayID = &id
	streamID := uint32(id)
	if !isBidirectionalStreamID(streamID) || s.isIncomingStream(streamID) {
		s.CloseConnectionWithDetails(qHTTPGoawayInvalidStreamID, "GOAWAY with invalid stream ID")
		return
	}
}

func (s *SpdySession) SendInitialData() {
	// All three static streams have IDs before CryptoConnect. As on the
	// connection, nested flushers defer delivery until the outer scope ends.
	flush := s.SendControlStream.ScopedPacketFlusher()
	defer flush()
	// SendInitialDataAfterSettings is empty on the proxy client.
	if err := s.SendControlStream.MaybeSendSettingsFrame(); err != nil {
		// Only a failure of the host random source reaches this path.
		s.closeWithError(err, silentClose)
	}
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
	decoder := NewHTTPDecoder(alpsDecoder)
	decoder.ProcessInput(alpsData)
	if alpsDecoder.getErrorDetail() != "" {
		return alpsDecoder.getErrorDetail()
	}
	if decoder.ErrorCode() != qNoError {
		return decoder.ErrorDetail()
	}
	if !decoder.AtFrameBoundary() {
		return "incomplete HTTP/3 frame"
	}
	return ""
}

func (s *SpdySession) OnAcceptCHFrameReceivedViaAlps(AcceptCHFrame) {}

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
	s.CloseConnectionWithDetails(qHTTPInvalidSettingValue, errorDetails)
	return false
}

func (s *SpdySession) onSetting(id, value uint64) bool {
	switch id {
	case SettingsQpackMaxTableCapacity:
		if !s.Encoder.SetMaximumDynamicTableCapacity(value) {
			details := fmt.Sprintf("Server sent an SETTINGS_QPACK_MAX_TABLE_CAPACITY: %d while current value is: %d", value, s.Encoder.MaximumDynamicTableCapacity())
			if s.wasZeroRTTRejected {
				s.CloseConnectionWithDetails(qHTTPZeroRTTRejectionSettingsMismatch, "Server rejected 0-RTT, aborting because "+details)
			} else {
				s.CloseConnectionWithDetails(qHTTPZeroRTTResumptionSettingsMismatch, details)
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
			if s.wasZeroRTTRejected {
				s.CloseConnectionWithDetails(qHTTPZeroRTTRejectionSettingsMismatch, "Server rejected 0-RTT, aborting because "+details)
			} else {
				s.CloseConnectionWithDetails(qHTTPZeroRTTResumptionSettingsMismatch, details)
			}
			return false
		}
		s.MaxOutboundHeaderListSize = value
	case SettingsQpackBlockedStreams:
		if !s.Encoder.SetMaximumBlockedStreams(value) {
			details := fmt.Sprintf("Server sent an SETTINGS_QPACK_BLOCKED_STREAMS: %d which reduces current value: %d", value, s.Encoder.MaximumBlockedStreams())
			if s.wasZeroRTTRejected {
				s.CloseConnectionWithDetails(qHTTPZeroRTTRejectionSettingsMismatch, "Server rejected 0-RTT, aborting because "+details)
			} else {
				s.CloseConnectionWithDetails(qHTTPZeroRTTResumptionSettingsMismatch, details)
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
		s.CloseConnectionWithDetails(qHTTPReceiveSPDYSetting,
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

func (s *SpdySession) CloseConnectionWithDetails(code QuicErrorCode, details string) {
	s.closeConnection(code, details, sendConnectionClosePacket)
}

func (s *SpdySession) IsConnected() bool { return s.err == nil }

func (s *Session) hasActiveRequestStreams() bool {
	return s.getNumActiveStreams()+s.numDrainingStreams > 0
}

func (s *SpdySession) processReadUnidirectionalPendingStream(pending *pendingStream) *Stream {
	iov := pending.sequencer.GetReadableRegion()
	if len(iov) == 0 {
		return nil
	}
	reader := newReader(iov)
	streamTypeLength := reader.PeekVarInt62Length()
	var streamType uint64
	if !reader.ReadVarInt62(&streamType) {
		if pending.sequencer.numBytesBuffered() == pending.sequencer.closeOffset {
			pending.sequencer.MarkConsumed(pending.sequencer.closeOffset)
		}
		return nil
	}
	pending.sequencer.MarkConsumed(uint64(streamTypeLength))

	switch streamType {
	case ControlStream:
		if s.receiveControlStream != nil {
			s.closeConnectionOnDuplicateHttp3UnidirectionalStreams("Control")
			return nil
		}
		s.receiveControlStream = newReceiveControlStream(pending, s)
		s.activateStream(s.receiveControlStream.Stream)
		return s.receiveControlStream.Stream
	case ServerPushStream:
		s.CloseConnectionWithDetails(qHTTPReceiveServerPush, "Received server push stream")
		return nil
	case QpackEncoderStream:
		if s.qpackEncoderReceiveStream != nil {
			s.closeConnectionOnDuplicateHttp3UnidirectionalStreams("QPACK encoder")
			return nil
		}
		s.qpackEncoderReceiveStream = newQpackReceiveStream(pending, s.Decoder.EncoderStreamReceiver())
		s.activateStream(s.qpackEncoderReceiveStream.Stream)
		return s.qpackEncoderReceiveStream.Stream
	case QpackDecoderStream:
		if s.qpackDecoderReceiveStream != nil {
			s.closeConnectionOnDuplicateHttp3UnidirectionalStreams("QPACK decoder")
			return nil
		}
		s.qpackDecoderReceiveStream = newQpackReceiveStream(pending, s.Encoder.DecoderStreamReceiver())
		s.activateStream(s.qpackDecoderReceiveStream.Stream)
		return s.qpackDecoderReceiveStream.Stream
	}
	// WebTransport is not negotiated by the proxy.
	s.maybeSendStopSendingFrame(pending.id, resetErrorFromInternal(rStreamStreamCreationError))
	pending.sequencer.stopReading()
	return nil
}

func (s *SpdySession) MaybeInitializeHttp3UnidirectionalStreams() {
	if s.SendControlStream == nil && s.canOpenNextOutgoingUnidirectionalStream() {
		sendControl := newStream(s.getNextOutgoingUnidirectionalStreamID(), s.Session, true)
		s.SendControlStream = newSendControlStream(sendControl, s.settings, s.packetCreator.random.secure)
		sendControl.sequencer.stream = s.SendControlStream
		s.activateStream(sendControl)
	}
	if s.qpackMaximumDynamicTableCapacity == 0 {
		return
	}
	if s.QpackDecoderSendStream == nil && s.canOpenNextOutgoingUnidirectionalStream() {
		decoderSend := newStream(s.getNextOutgoingUnidirectionalStreamID(), s.Session, true)
		s.QpackDecoderSendStream = newQpackSendStream(decoderSend, QpackDecoderStream)
		decoderSend.sequencer.stream = s.QpackDecoderSendStream
		s.activateStream(decoderSend)
		s.Decoder.SetQpackStreamSenderDelegate(s.QpackDecoderSendStream)
	}
	if s.QpackEncoderSendStream == nil && s.canOpenNextOutgoingUnidirectionalStream() {
		encoderSend := newStream(s.getNextOutgoingUnidirectionalStreamID(), s.Session, true)
		s.QpackEncoderSendStream = newQpackSendStream(encoderSend, QpackEncoderStream)
		encoderSend.sequencer.stream = s.QpackEncoderSendStream
		s.activateStream(encoderSend)
		s.Encoder.SetQpackStreamSenderDelegate(s.QpackEncoderSendStream)
	}
}

func (s *SpdySession) MaybeBundleOpportunistically() {
	if s.Decoder != nil && s.IsConnected() {
		s.Decoder.FlushDecoderStream()
	}
}

func (s *SpdySession) closeConnectionOnDuplicateHttp3UnidirectionalStreams(streamType string) {
	s.CloseConnectionWithDetails(qHTTPDuplicateUnidirectionalStream, streamType+" stream is received twice.")
}

func (s *SpdySession) localHTTPDatagramSupport() HTTPDatagramSupport { return DatagramRFC }

func (s *SpdySession) OnDatagramReceived(datagram []byte) {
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
		s.CloseConnectionWithDetails(qHTTPFrameError,
			fmt.Sprintf("Received HTTP Datagram with invalid quarter stream ID %d", streamID))
		return
	}
	streamID *= httpDatagramStreamIDDivisor
	stream := s.getActiveStream(uint32(streamID))
	if stream == nil {
		return
	}
	if client := stream.ClientStream(); client != nil {
		client.onDatagramReceived(&reader)
	}
}

func (s *SpdySession) SupportsH3Datagram() bool { return s.HTTPDatagramSupport != DatagramNone }

// QuicConnection::TearDownLocalConnectionState closes streams synchronously.
// The Go packet loop closes them after the decoder returns. Detach the
// control visitor and blocked QPACK observers before it reads another frame
// or instruction from the same input.
func (s *SpdySession) cancelStreamCallbacks() {
	s.ControlStreamVisitor = s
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

func (s *Session) shouldKeepConnectionAlive() bool {
	return s.getNumActiveStreams()+s.pendingStreamMap.Size() > 0 || s.numOutgoingDrainingStreams > 0
}

func (s *Session) usesPendingStreamForFrame(typ quicFrameType, streamID uint32) bool {
	return s.application != nil && (typ == frameStream || typ == frameRSTStream) &&
		getStreamType(streamID, s.isIncomingStream(streamID)) == readUnidirectional
}

func (s *Session) onSpdyNewEncryptionKeyAvailable(level encryptionLevel, encrypter *quicCrypter) {
	s.onSessionNewEncryptionKeyAvailable(level, encrypter)
	if s.cryptoStream.encryptionEstablished && s.application != nil {
		s.application.SendInitialData()
	}
}
