// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/quic_spdy_stream.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"fmt"
	"io"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
)

// HttpDecoderVisitor forwards request frames to its stream. Only the
// IETF QUIC path is reachable on this connection.
type httpDecoderVisitor struct {
	stream *SpdyStream
}

func (v *httpDecoderVisitor) OnError(decoder *Decoder) {
	v.stream.onUnrecoverableError(decoder.ErrorCode(), decoder.ErrorDetail())
}

func (v *httpDecoderVisitor) OnMaxPushIDFrame() bool {
	v.closeConnectionOnWrongFrame("Max Push Id")
	return false
}

func (v *httpDecoderVisitor) OnGoAwayFrame(GoAwayFrame) bool {
	v.closeConnectionOnWrongFrame("Goaway")
	return false
}

func (v *httpDecoderVisitor) OnSettingsFrameStart(uint64) bool {
	v.closeConnectionOnWrongFrame("Settings")
	return false
}

func (v *httpDecoderVisitor) OnSettingsFrame(SettingsFrame) bool {
	v.closeConnectionOnWrongFrame("Settings")
	return false
}

func (v *httpDecoderVisitor) OnDataFrameStart(headerLength, payloadLength uint64) bool {
	return v.stream.OnDataFrameStart(headerLength, payloadLength)
}

func (v *httpDecoderVisitor) OnDataFramePayload(payload []byte) bool {
	return v.stream.OnDataFramePayload(payload)
}

func (v *httpDecoderVisitor) OnDataFrameEnd() bool {
	return v.stream.OnDataFrameEnd()
}

func (v *httpDecoderVisitor) OnHeadersFrameStart(headerLength, payloadLength uint64) bool {
	return v.stream.OnHeadersFrameStart(headerLength, payloadLength)
}

func (v *httpDecoderVisitor) OnHeadersFramePayload(payload []byte) bool {
	return v.stream.OnHeadersFramePayload(payload)
}

func (v *httpDecoderVisitor) OnHeadersFrameEnd() bool {
	return v.stream.OnHeadersFrameEnd()
}

func (v *httpDecoderVisitor) OnPriorityUpdateFrameStart(uint64) bool {
	v.closeConnectionOnWrongFrame("Priority update")
	return false
}

func (v *httpDecoderVisitor) OnPriorityUpdateFrame(PriorityUpdateFrame) bool {
	v.closeConnectionOnWrongFrame("Priority update")
	return false
}

func (v *httpDecoderVisitor) OnOriginFrameStart(uint64) bool {
	v.closeConnectionOnWrongFrame("ORIGIN")
	return false
}

func (v *httpDecoderVisitor) OnOriginFrame(OriginFrame) bool {
	v.closeConnectionOnWrongFrame("ORIGIN")
	return false
}

func (v *httpDecoderVisitor) OnAcceptCHFrameStart(uint64) bool {
	v.closeConnectionOnWrongFrame("ACCEPT_CH")
	return false
}

func (v *httpDecoderVisitor) OnAcceptCHFrame(AcceptCHFrame) bool {
	v.closeConnectionOnWrongFrame("ACCEPT_CH")
	return false
}

func (v *httpDecoderVisitor) OnWebTransportStreamFrameType(uint64, uint64) {
	// This session never enables WebTransport stream parsing.
}

func (v *httpDecoderVisitor) OnMetadataFrameStart(headerLength, payloadLength uint64) bool {
	return v.stream.OnMetadataFrameStart(headerLength, payloadLength)
}

func (v *httpDecoderVisitor) OnMetadataFramePayload(payload []byte) bool {
	return v.stream.OnMetadataFramePayload(payload)
}

func (v *httpDecoderVisitor) OnMetadataFrameEnd() bool {
	return v.stream.OnMetadataFrameEnd()
}

func (v *httpDecoderVisitor) OnUnknownFrameStart(frameType FrameType, headerLength, payloadLength uint64) bool {
	return v.stream.OnUnknownFrameStart(frameType, headerLength, payloadLength)
}

func (v *httpDecoderVisitor) OnUnknownFramePayload(payload []byte) bool {
	return v.stream.OnUnknownFramePayload(payload)
}

func (v *httpDecoderVisitor) OnUnknownFrameEnd() bool { return v.stream.OnUnknownFrameEnd() }

func (v *httpDecoderVisitor) closeConnectionOnWrongFrame(frameType string) {
	v.stream.onUnrecoverableError(HTTPFrameUnexpectedOnSpdyStream,
		frameType+" frame received on data stream")
}

// The stream sequencer lends immutable regions until MarkConsumed. Its
// read cursor can lag behind the decoder by the length of unread DATA.
type RequestSequencer interface {
	PeekRegion(offset uint64) ([]byte, error)
	MarkConsumed(uint64)
	ReadState() core.StreamReadState
	ResetWithError(code uint64, maybeBundle func())
}

type StreamWriter interface {
	WriteOrBufferData(data []byte, fin bool) error
	ScopedPacketFlusher() func()
}

type HeadersWriter interface {
	WriteHeadersFrame(header, encodedHeaders []byte, fin bool) error
	ScopedPacketFlusher() func()
}

type BodyWriter interface {
	WriteOrBufferBody(header, body []byte, fin bool) (int, error)
}

// StreamVisitor is implemented by QuicChromiumClientStream. The owning
// session serializes every callback, including QPACK unblocking.
type StreamVisitor interface {
	OnInitialHeadersComplete(qpack.QuicHeaderList, uint64)
	OnTrailingHeadersComplete(*common.HttpHeaderBlock, uint64)
	OnHeadersUnblocked(error)
	OnBodyAvailable()
}

type SpdyStream struct {
	sequencer      RequestSequencer
	ResetCode      uint64
	id             uint64
	readSideClosed bool

	spdySession                                   *SpdySession
	onBodyAvailableCalledBecauseSequencerIsClosed bool
	visitor                                       StreamVisitor
	blockedOnDecodingHeaders                      bool
	headersDecompressed                           bool
	headerListSizeLimitExceeded                   bool
	headerList                                    qpack.QuicHeaderList
	headersPayloadLength                          uint64
	trailersDecompressed                          bool
	trailersConsumed                              bool
	receivedTrailers                              common.HttpHeaderBlock
	qpackDecodedHeadersAccumulator                *qpack.DecodedHeadersAccumulator
	decoder                                       *Decoder
	bodyManager                                   StreamBodyManager
	sequencerOffset                               uint64
	isDecoderProcessingInput                      bool
	lastSentPriority                              core.HttpStreamPriority
	datagramVisitor                               http3DatagramVisitor
	invalidRequestDetails                         string
}

func NewSpdyStream(session *SpdySession, id uint64, sequencer RequestSequencer, visitor StreamVisitor) *SpdyStream {
	s := &SpdyStream{
		id: id, spdySession: session, sequencer: sequencer, visitor: visitor,
		lastSentPriority: core.HttpStreamPriority{Urgency: core.DefaultUrgency, Incremental: core.DefaultIncremental},
	}
	s.decoder = NewDecoder(&httpDecoderVisitor{s})
	return s
}

func (s *SpdyStream) WriteHeaders(writer HeadersWriter, headerBlock *common.HttpHeaderBlock, fin bool) (int, error) {
	// QPACK instructions and request-stream HEADERS share a packet flusher.
	flush := writer.ScopedPacketFlusher()
	defer flush()
	return s.writeHeadersImpl(writer, headerBlock, fin)
}

// The transport holds one packet flusher over WriteDataFrameHeader and
// WriteOrBufferData, so a Go deadline cannot separate their admission.
func (s *SpdyStream) WriteOrBufferBody(writer BodyWriter, data []byte, fin bool) (int, error) {
	if len(data) == 0 {
		return writer.WriteOrBufferBody(nil, data, fin)
	}
	header := SerializeDataFrameHeader(uint64(len(data)))
	return writer.WriteOrBufferBody(header, data, fin)
}

func (s *SpdyStream) Readv(iov ...[]byte) int {
	bytesRead := 0
	s.sequencer.MarkConsumed(s.bodyManager.ReadBody(iov, &bytesRead))
	return bytesRead
}

func (s *SpdyStream) IsDoneReading() bool {
	state := s.sequencer.ReadState()
	doneReadingHeaders := s.FinishedReadingHeaders()
	doneReadingBody := state.SequencerClosed
	doneReadingTrailers := s.FinishedReadingTrailers(state.FinReceived)
	return doneReadingHeaders && doneReadingBody && doneReadingTrailers
}

func (s *SpdyStream) HasBytesToRead() bool       { return s.bodyManager.HasBytesToRead() }
func (s *SpdyStream) TrailersDecompressed() bool { return s.trailersDecompressed }
func (s *SpdyStream) MarkTrailersConsumed()      { s.trailersConsumed = true }

func (s *SpdyStream) ConsumeHeaderList() {
	s.headerList.Clear()
	if !s.FinishedReadingHeaders() {
		return
	}
	if s.bodyManager.HasBytesToRead() {
		s.handleBodyAvailable()
		return
	}
	if s.sequencer.ReadState().SequencerClosed && !s.onBodyAvailableCalledBecauseSequencerIsClosed {
		s.onBodyAvailableCalledBecauseSequencerIsClosed = true
		s.handleBodyAvailable()
	}
}

func (s *SpdyStream) nextHeaderIsTrailer() bool { return s.headersDecompressed }

func (s *SpdyStream) onStreamHeaderList(frameLen uint64, headerList qpack.QuicHeaderList) {
	// The upstream User-Agent notification is only used to start an
	// optional loss detection tuner. Chromium does not install one.
	if s.headerListSizeLimitExceeded {
		s.onHeadersTooLarge()
		if s.IsDoneReading() {
			return
		}
	}
	if !s.nextHeaderIsTrailer() {
		s.visitor.OnInitialHeadersComplete(headerList, frameLen)
	} else {
		s.onTrailingHeadersComplete(frameLen, headerList)
	}
}

func (s *SpdyStream) OnHeadersDecoded(headers qpack.QuicHeaderList, headerListSizeLimitExceeded bool) {
	s.headerListSizeLimitExceeded = headerListSizeLimitExceeded
	s.resetDecodedHeadersAccumulator()
	s.onStreamHeaderList(s.headersPayloadLength, headers)
	if s.blockedOnDecodingHeaders {
		s.blockedOnDecodingHeaders = false
		// Resume synchronously before the QPACK stream returns its credit.
		s.visitor.OnHeadersUnblocked(s.OnDataAvailable())
	}
}

func (s *SpdyStream) OnHeaderDecodingError(errorCode qpack.ErrorCode, errorMessage string) {
	s.resetDecodedHeadersAccumulator()
	kind := "headers"
	if s.headersDecompressed {
		kind = "trailers"
	}
	connectionCloseErrorMessage := fmt.Sprintf("Error decoding %s on stream %d: %s", kind, s.id, errorMessage)
	s.onUnrecoverableError(ErrorCode(errorCode), connectionCloseErrorMessage)
}

// QuicStream::OnUnrecoverableError (quic/core/quic_stream.cc).
// The stream delegate is always the owning HTTP/3 session.
func (s *SpdyStream) onUnrecoverableError(code ErrorCode, details string) {
	s.spdySession.onStreamError(code, details)
}

func (s *SpdyStream) MaybeSendPriorityUpdateFrame(priority core.HttpStreamPriority) error {
	if s.lastSentPriority == priority {
		return nil
	}
	s.lastSentPriority = priority
	return s.spdySession.WriteHttp3PriorityUpdate(uint32(s.id), priority)
}

func (s *SpdyStream) onHeadersTooLarge() {
	s.ResetWithError(HeadersTooLarge)
}

func (s *SpdyStream) OnInitialHeadersComplete(headerList qpack.QuicHeaderList, _ uint64) {
	s.headersDecompressed = true
	// QuicHeaderList copy assignment retains a private sequence. The header
	// strings are immutable, but the caller still owns its slice of pairs.
	s.headerList = headerList
	s.headerList.Headers = append(common.Headers(nil), headerList.Headers...)
	headerTooLarge := s.headerListSizeLimitExceeded
	if !areHeaderFieldValuesValid(headerList) {
		s.OnInvalidHeaders()
		return
	}
	if !headerTooLarge && !s.validateReceivedHeaders(headerList) {
		// quic_act_upon_invalid_header is enabled for this client.
		s.OnInvalidHeaders()
		return
	}
	// No WebTransport or server-side priority handling. QPACK delivers
	// the header list with fin=false before returning to the derived stream.
}

func (s *SpdyStream) SetHeadersDecompressed(value bool) { s.headersDecompressed = value }

func (s *SpdyStream) onTrailingHeadersComplete(frameLen uint64, headerList qpack.QuicHeaderList) {
	if !CopyAndValidateTrailers(headerList, &s.receivedTrailers) {
		s.spdySession.onStreamError(InvalidHeadersStreamData, "Trailers are malformed")
		return
	}
	s.trailersDecompressed = true
	s.visitor.OnTrailingHeadersComplete(&s.receivedTrailers, frameLen)
}

// QuicSpdyStream::OnStreamReset. The packet loop resumes the base
// QuicStream handler after this callback, even for repeated resets.
func (s *SpdyStream) OnStreamReset() {
	if !s.sequencer.ReadState().FinReceived && s.spdySession.Decoder != nil {
		s.spdySession.Decoder.OnStreamReset(s.id)
		s.resetDecodedHeadersAccumulator()
	}
}

// ResetWithError runs before the local transport reset. This cancellation
// is independent of a peer RESET_STREAM that closed only our read side.
func (s *SpdyStream) ResetWithError(code uint64) {
	if !s.sequencer.ReadState().FinReceived && s.spdySession.Decoder != nil {
		s.spdySession.Decoder.OnStreamReset(s.id)
		s.resetDecodedHeadersAccumulator()
	}
	// The base stream suppresses duplicate transport resets. The QPACK
	// cancellation above must still run for each call. Remember the
	// first code until the decoder returns to the Chromium handle.
	if s.ResetCode == 0 {
		s.ResetCode = code
	}
	// ConsumeRetransmittableControlFrame can flush queued QPACK
	// instructions here while the HTTP/3 callback lock is still held.
	s.sequencer.ResetWithError(code, s.spdySession.MaybeBundleOpportunistically)
	// QuicStream::MaybeSendStopSending calls the virtual CloseReadSide.
	// The transport released the sequencer, so drop borrowed DATA now.
	s.CloseReadSide()
}

func (s *SpdyStream) BlockedOnDecodingHeaders() bool { return s.blockedOnDecodingHeaders }
func (s *SpdyStream) SequencerOffset() uint64        { return s.sequencerOffset }

func (s *SpdyStream) OnDataAvailable() error {
	if s.isDecoderProcessingInput {
		return nil
	}
	if s.blockedOnDecodingHeaders {
		return nil
	}
	var iov []byte
	var err error
	for s.spdySession.IsConnected() && !s.isReadingStopped() && s.decoder.ErrorCode() == NoError {
		iov, err = s.sequencer.PeekRegion(s.sequencerOffset)
		if len(iov) == 0 {
			break
		}
		s.isDecoderProcessingInput = true
		processedBytes := s.decoder.ProcessInput(iov)
		s.isDecoderProcessingInput = false
		if !s.spdySession.IsConnected() {
			return nil
		}
		s.sequencerOffset += uint64(processedBytes)
		if s.blockedOnDecodingHeaders {
			return nil
		}
	}
	if err != nil && err != io.EOF {
		return err
	}
	// A reset during ProcessInput can stop the loop before another peek.
	sequencerClosed := s.sequencer.ReadState().SequencerClosed
	// quic_fin_before_completed_http_headers is enabled.
	if sequencerClosed && !s.headersDecompressed {
		s.onUnrecoverableError(HTTPInvalidFrameSequenceOnSpdyStream,
			"Received FIN before finishing receiving HTTP headers.")
		return nil
	}
	if !s.FinishedReadingHeaders() {
		return err
	}
	if s.bodyManager.HasBytesToRead() {
		s.handleBodyAvailable()
		return err
	}
	if sequencerClosed && !s.onBodyAvailableCalledBecauseSequencerIsClosed {
		s.onBodyAvailableCalledBecauseSequencerIsClosed = true
		s.handleBodyAvailable()
	}
	return err
}

// OnClose releases a blocked QPACK observer even when a FIN suppressed
// the Stream Cancellation instruction during a reset.
func (s *SpdyStream) OnClose() {
	s.resetDecodedHeadersAccumulator()
	s.blockedOnDecodingHeaders = false
	s.headerList.Clear()
}

func (s *SpdyStream) resetDecodedHeadersAccumulator() {
	if s.qpackDecodedHeadersAccumulator != nil {
		s.qpackDecodedHeadersAccumulator.Close()
		s.qpackDecodedHeadersAccumulator = nil
	}
}

func (s *SpdyStream) FinishedReadingHeaders() bool {
	return s.headersDecompressed && len(s.headerList.Headers) == 0
}

func ParseHeaderStatusCode(header *common.HttpHeaderBlock) (int, bool) {
	it := header.Find(http2.HTTP2StatusHeader)
	if it == nil {
		return 0, false
	}
	return parseHeaderStatusCode(it.Value())
}

func parseHeaderStatusCode(status string) (int, bool) {
	if len(status) != 3 {
		return 0, false
	}
	if status[0] < '1' || status[0] > '5' {
		return 0, false
	}
	if status[1] < '0' || status[1] > '9' || status[2] < '0' || status[2] > '9' {
		return 0, false
	}
	var statusCode int32
	ok := common.SimpleAtoi(status, &statusCode)
	return int(statusCode), ok
}

func (s *SpdyStream) FinishedReadingTrailers(finReceived bool) bool {
	if !finReceived {
		return false
	}
	if !s.trailersDecompressed {
		return true
	}
	return s.trailersConsumed
}

func (s *SpdyStream) OnDataFrameStart(headerLength, payloadLength uint64) bool {
	if !s.headersDecompressed || s.trailersDecompressed {
		s.spdySession.onStreamError(HTTPInvalidFrameSequenceOnSpdyStream, "Unexpected DATA frame received.")
		return false
	}
	s.sequencer.MarkConsumed(s.bodyManager.OnNonBody(headerLength))
	return !s.isReadingStopped()
}

func (s *SpdyStream) OnDataFramePayload(payload []byte) bool {
	s.bodyManager.OnBody(payload)
	return true
}

func (s *SpdyStream) OnDataFrameEnd() bool { return true }

func (s *SpdyStream) OnHeadersFrameStart(headerLength, payloadLength uint64) bool {
	s.headersPayloadLength = payloadLength
	if s.trailersDecompressed {
		s.spdySession.onStreamError(HTTPInvalidFrameSequenceOnSpdyStream,
			"HEADERS frame received after trailing HEADERS.")
		return false
	}
	s.sequencer.MarkConsumed(s.bodyManager.OnNonBody(headerLength))
	s.qpackDecodedHeadersAccumulator = qpack.NewDecodedHeadersAccumulator(
		s.id, s.spdySession.Decoder, s, s.spdySession.MaxInboundHeaderListSize)
	return !s.isReadingStopped()
}

func (s *SpdyStream) OnHeadersFramePayload(payload []byte) bool {
	if s.qpackDecodedHeadersAccumulator == nil {
		s.OnHeaderDecodingError(qpack.InternalError, "qpack_decoded_headers_accumulator_ is nullptr")
		return false
	}
	s.qpackDecodedHeadersAccumulator.Decode(payload)
	if s.qpackDecodedHeadersAccumulator == nil {
		return false
	}
	s.sequencer.MarkConsumed(s.bodyManager.OnNonBody(uint64(len(payload))))
	return !s.isReadingStopped()
}

func (s *SpdyStream) OnHeadersFrameEnd() bool {
	if s.qpackDecodedHeadersAccumulator == nil {
		s.OnHeaderDecodingError(qpack.InternalError, "qpack_decoded_headers_accumulator_ is nullptr")
		return false
	}
	s.qpackDecodedHeadersAccumulator.EndHeaderBlock()
	if s.qpackDecodedHeadersAccumulator != nil {
		s.blockedOnDecodingHeaders = true
		return false
	}
	return !s.sequencer.ReadState().SequencerClosed && !s.isReadingStopped()
}

// The proxy has no metadata visitor. METADATA follows the unknown-frame path.
func (s *SpdyStream) OnMetadataFrameStart(headerLength, payloadLength uint64) bool {
	return s.OnUnknownFrameStart(Metadata, headerLength, payloadLength)
}

func (s *SpdyStream) OnMetadataFramePayload(payload []byte) bool {
	return s.OnUnknownFramePayload(payload)
}

func (s *SpdyStream) OnMetadataFrameEnd() bool {
	return s.OnUnknownFrameEnd()
}

func (s *SpdyStream) OnUnknownFrameStart(_ FrameType, headerLength, _ uint64) bool {
	s.sequencer.MarkConsumed(s.bodyManager.OnNonBody(headerLength))
	return !s.isReadingStopped()
}

func (s *SpdyStream) OnUnknownFramePayload(payload []byte) bool {
	s.sequencer.MarkConsumed(s.bodyManager.OnNonBody(uint64(len(payload))))
	return !s.isReadingStopped()
}

func (s *SpdyStream) OnUnknownFrameEnd() bool { return true }

func (s *SpdyStream) writeHeadersImpl(writer HeadersWriter, headerBlock *common.HttpHeaderBlock, fin bool) (int, error) {
	encodedHeaders := s.spdySession.Encoder.EncodeHeaderList(s.id, headerBlock, nil)
	if stream := s.spdySession.QpackEncoderSendStream; stream != nil && stream.Err != nil {
		return 0, stream.Err
	}
	headersFrameHeader := SerializeHeadersFrameHeader(uint64(len(encodedHeaders)))
	// The stream owns send_buffer(). Record the unacknowledged prefix
	// interval under the same lock as WriteOrBufferData.
	if err := writer.WriteHeadersFrame(headersFrameHeader, encodedHeaders, fin); err != nil {
		return 0, err
	}
	return len(encodedHeaders), nil
}

func (s *SpdyStream) handleBodyAvailable() {
	// CONNECT uses the regular byte stream, without a capsule parser.
	s.visitor.OnBodyAvailable()
}

func isValidHeaderName(name string) bool {
	if name == "" {
		return true
	}
	if name[0] == ':' {
		name = name[1:]
	}
	return http2.IsValidHeaderName(name)
}

func (s *SpdyStream) validateReceivedHeaders(headerList qpack.QuicHeaderList) bool {
	for _, pair := range headerList.Headers {
		name := pair.Name
		if !isValidHeaderName(name) {
			s.invalidRequestDetails = "Invalid character in header name " + name
			return false
		}
		if name == "host" {
			continue
		}
		if decoder.GetInvalidHttp2HeaderSet().Contains(name) {
			s.invalidRequestDetails = name + " header is not allowed"
			return false
		}
	}
	return true
}

func areHeaderFieldValuesValid(headerList qpack.QuicHeaderList) bool {
	for _, pair := range headerList.Headers {
		value := pair.Value
		for i := 0; i < len(value); i++ {
			c := value[i]
			if c == '\x00' || c == '\n' || c == '\r' {
				return false
			}
		}
	}
	return true
}

func (s *SpdyStream) isReadingStopped() bool {
	return s.readSideClosed || !s.spdySession.IsConnected()
}

func (s *SpdyStream) OnInvalidHeaders() { s.ResetWithError(BadApplicationPayload) }

func (s *SpdyStream) CloseReadSide() {
	s.readSideClosed = true
	s.bodyManager.Clear()
}

// A TCP CONNECT stream has no registered HTTP/3 datagram visitor.
type http3DatagramVisitor interface {
	OnHTTP3Datagram(streamID uint64, payload []byte)
}

func (s *SpdyStream) handleReceivedDatagram(payload []byte) {
	if s.datagramVisitor == nil {
		return
	}
	s.datagramVisitor.OnHTTP3Datagram(s.id, payload)
}

func (s *SpdyStream) onDatagramReceived(reader *common.DataReader) {
	if !s.headersDecompressed {
		return
	}
	s.handleReceivedDatagram(reader.ReadRemainingPayload())
}
