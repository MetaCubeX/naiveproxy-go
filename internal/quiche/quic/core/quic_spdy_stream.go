// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/quic_spdy_stream.{h,cc},
// quiche/quic/core/http/{quic_send_control_stream,quic_receive_control_stream}.cc
// and quiche/quic/core/qpack/{qpack_send_stream,qpack_receive_stream}.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"fmt"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
)

// HttpDecoderVisitor forwards request frames to its stream. Only the
// IETF QUIC path is reachable on this connection.
type httpDecoderVisitor struct {
	stream *SpdyStream
}

func (v *httpDecoderVisitor) OnError(decoder *HTTPDecoder) {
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
	v.stream.onUnrecoverableError(qHTTPFrameUnexpectedOnSPDYStream,
		frameType+" frame received on data stream")
}

// StreamVisitor is implemented by QuicChromiumClientStream. The owning
// session serializes every callback, including QPACK unblocking.
type StreamVisitor interface {
	OnInitialHeadersComplete(qpack.QuicHeaderList, uint64)
	OnTrailingHeadersComplete(*common.HttpHeaderBlock, uint64)
	OnBodyAvailable()
}

type SpdyStream struct {
	*Stream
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
	decoder                                       *HTTPDecoder
	bodyManager                                   StreamBodyManager
	sequencerOffset                               uint64
	isDecoderProcessingInput                      bool
	ackListener                                   streamAckListener
	unackedFrameHeadersOffsets                    intervalSet
	lastSentPriority                              HttpStreamPriority
	datagramVisitor                               http3DatagramVisitor
	invalidRequestDetails                         string
}

func NewSpdyStream(session *SpdySession, stream *Stream, visitor StreamVisitor) *SpdyStream {
	s := &SpdyStream{
		spdySession: session, Stream: stream, visitor: visitor,
		lastSentPriority: HttpStreamPriority{Urgency: DefaultUrgency, Incremental: DefaultIncremental},
	}
	s.decoder = NewHTTPDecoder(&httpDecoderVisitor{s})
	return s
}

func (s *SpdyStream) WriteHeaders(headerBlock *common.HttpHeaderBlock, fin bool) int {
	// QPACK instructions and request-stream HEADERS share a packet flusher.
	defer s.ScopedPacketFlusher()()
	return s.writeHeadersImpl(headerBlock, fin)
}

// A nonempty DATA frame holds the packet flusher over the header and the
// payload. Keep the two writes separate through QuicStream::WriteBufferedData.
func (st *SpdyStream) WriteOrBufferBody(data []byte, fin bool) {
	if len(data) == 0 {
		st.WriteOrBufferData(data, fin)
		return
	}
	defer st.ScopedPacketFlusher()()
	st.writeDataFrameHeader(uint64(len(data)), true)
	st.WriteOrBufferData(data, fin)
}

func (s *SpdyStream) Readv(iov ...[]byte) int {
	bytesRead := 0
	s.sequencer.MarkConsumed(s.bodyManager.ReadBody(iov, &bytesRead))
	return bytesRead
}

func (s *SpdyStream) IsDoneReading() bool {
	doneReadingHeaders := s.FinishedReadingHeaders()
	doneReadingBody := s.sequencer.isClosed()
	doneReadingTrailers := s.FinishedReadingTrailers()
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
	if s.sequencer.isClosed() && !s.onBodyAvailableCalledBecauseSequencerIsClosed {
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
		s.OnDataAvailable()
	}
}

func (s *SpdyStream) OnHeaderDecodingError(errorCode qpack.ErrorCode, errorMessage string) {
	s.resetDecodedHeadersAccumulator()
	kind := "headers"
	if s.headersDecompressed {
		kind = "trailers"
	}
	connectionCloseErrorMessage := fmt.Sprintf("Error decoding %s on stream %d: %s", kind, s.ID(), errorMessage)
	s.onUnrecoverableError(QuicErrorCode(errorCode), connectionCloseErrorMessage)
}

func (s *SpdyStream) MaybeSendPriorityUpdateFrame() {
	if s.lastSentPriority == s.priority {
		return
	}
	s.lastSentPriority = s.priority
	s.spdySession.WriteHttp3PriorityUpdate(uint32(s.ID()), s.priority)
}

func (s *SpdyStream) onHeadersTooLarge() {
	s.Reset(rHeadersTooLarge)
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
		s.spdySession.onStreamError(qInvalidHeadersStreamData, "Trailers are malformed")
		return
	}
	s.trailersDecompressed = true
	s.visitor.OnTrailingHeadersComplete(&s.receivedTrailers, frameLen)
}

// Cancel QPACK before the base stream checks the final offset.
func (s *SpdyStream) onStreamReset(frame quicFrame) {
	if !s.FinReceived() && s.spdySession.Decoder != nil {
		s.spdySession.Decoder.OnStreamReset(s.ID())
		s.resetDecodedHeadersAccumulator()
	}
	s.Stream.onStreamReset(frame)
}

// ResetWithError runs before the local transport reset. This cancellation
// is independent of a peer RESET_STREAM that closed only our read side.
func (s *SpdyStream) ResetWithError(code ResetStreamError) {
	if !s.FinReceived() && s.spdySession.Decoder != nil {
		s.spdySession.Decoder.OnStreamReset(s.ID())
		s.resetDecodedHeadersAccumulator()
	}
	s.Stream.ResetWithError(code)
}

func (s *SpdyStream) BlockedOnDecodingHeaders() bool { return s.blockedOnDecodingHeaders }

func (s *SpdyStream) OnDataAvailable() {
	if s.isDecoderProcessingInput {
		return
	}
	if s.blockedOnDecodingHeaders {
		return
	}
	var iov []byte
	for s.spdySession.IsConnected() && !s.ReadingStopped() && s.decoder.ErrorCode() == qNoError {
		iov = s.sequencer.peekRegion(s.sequencerOffset)
		if len(iov) == 0 {
			break
		}
		s.isDecoderProcessingInput = true
		processedBytes := s.decoder.ProcessInput(iov)
		s.isDecoderProcessingInput = false
		if !s.spdySession.IsConnected() {
			return
		}
		s.sequencerOffset += uint64(processedBytes)
		if s.blockedOnDecodingHeaders {
			return
		}
	}
	// A reset during ProcessInput can stop the loop before another peek.
	sequencerClosed := s.sequencer.isClosed()
	// quic_fin_before_completed_http_headers is enabled.
	if sequencerClosed && !s.headersDecompressed {
		s.onUnrecoverableError(qHTTPInvalidFrameSequenceOnSPDYStream,
			"Received FIN before finishing receiving HTTP headers.")
		return
	}
	if !s.FinishedReadingHeaders() {
		return
	}
	if s.bodyManager.HasBytesToRead() {
		s.handleBodyAvailable()
		return
	}
	if sequencerClosed && !s.onBodyAvailableCalledBecauseSequencerIsClosed {
		s.onBodyAvailableCalledBecauseSequencerIsClosed = true
		s.handleBodyAvailable()
	}
}

func (s *SpdyStream) OnClose() {
	s.Stream.OnClose()
	s.resetDecodedHeadersAccumulator()
	s.blockedOnDecodingHeaders = false
}

// QuicChromiumClientStream::OnClose calls QuicStream directly. Release
// members in reverse declaration order (quic_spdy_stream.h) before the
// base stream, including any QPACK observer retained across FIN.
func (s *SpdyStream) destroy() {
	s.datagramVisitor = nil
	s.unackedFrameHeadersOffsets = nil
	s.ackListener = nil
	s.bodyManager = StreamBodyManager{}
	s.decoder = nil
	s.resetDecodedHeadersAccumulator()
	s.receivedTrailers.Clear()
	s.headerList.Clear()
	s.blockedOnDecodingHeaders = false
	s.visitor = nil
	s.Stream.destroy()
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

func (s *SpdyStream) FinishedReadingTrailers() bool {
	if !s.FinReceived() {
		return false
	}
	if !s.trailersDecompressed {
		return true
	}
	return s.trailersConsumed
}

func (s *SpdyStream) OnDataFrameStart(headerLength, payloadLength uint64) bool {
	if !s.headersDecompressed || s.trailersDecompressed {
		s.spdySession.onStreamError(qHTTPInvalidFrameSequenceOnSPDYStream, "Unexpected DATA frame received.")
		return false
	}
	s.sequencer.MarkConsumed(s.bodyManager.OnNonBody(headerLength))
	return !s.ReadingStopped()
}

func (s *SpdyStream) OnDataFramePayload(payload []byte) bool {
	s.bodyManager.OnBody(payload)
	return true
}

func (s *SpdyStream) OnDataFrameEnd() bool { return true }

func (s *SpdyStream) OnHeadersFrameStart(headerLength, payloadLength uint64) bool {
	s.headersPayloadLength = payloadLength
	if s.trailersDecompressed {
		s.spdySession.onStreamError(qHTTPInvalidFrameSequenceOnSPDYStream,
			"HEADERS frame received after trailing HEADERS.")
		return false
	}
	s.sequencer.MarkConsumed(s.bodyManager.OnNonBody(headerLength))
	s.qpackDecodedHeadersAccumulator = qpack.NewDecodedHeadersAccumulator(
		s.ID(), s.spdySession.Decoder, s, s.spdySession.MaxInboundHeaderListSize)
	return !s.ReadingStopped()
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
	return !s.ReadingStopped()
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
	return !s.sequencer.isClosed() && !s.ReadingStopped()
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
	return !s.ReadingStopped()
}

func (s *SpdyStream) OnUnknownFramePayload(payload []byte) bool {
	s.sequencer.MarkConsumed(s.bodyManager.OnNonBody(uint64(len(payload))))
	return !s.ReadingStopped()
}

func (s *SpdyStream) OnUnknownFrameEnd() bool { return true }

func (s *SpdyStream) writeHeadersImpl(headerBlock *common.HttpHeaderBlock, fin bool) int {
	encodedHeaders := s.spdySession.Encoder.EncodeHeaderList(s.ID(), headerBlock, nil)
	headersFrameHeader := SerializeHeadersFrameHeader(uint64(len(encodedHeaders)))
	offset := s.sendBuffer.streamOffset
	s.unackedFrameHeadersOffsets.add(offset, offset+uint64(len(headersFrameHeader)))
	frame := make([]byte, 0, len(headersFrameHeader)+len(encodedHeaders))
	frame = append(frame, headersFrameHeader...)
	frame = append(frame, encodedHeaders...)
	s.WriteOrBufferData(frame, fin)
	return len(encodedHeaders)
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

func (s *SpdyStream) OnInvalidHeaders() { s.Reset(rBadApplicationPayload) }

func (s *SpdyStream) CloseReadSide() {
	s.Stream.CloseReadSide()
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
	s.datagramVisitor.OnHTTP3Datagram(s.ID(), payload)
}

func (s *SpdyStream) onDatagramReceived(reader *common.DataReader) {
	if !s.headersDecompressed {
		return
	}
	s.handleReceivedDatagram(reader.ReadRemainingPayload())
}

// QuicSpdyStream enables level triggering for HTTP/3 after the base stream
// is initialized. Static send streams use QuicStream directly.
func newSpdyStream(id uint32, session *Session) *Stream {
	st := newStream(id, session, false)
	st.sequencer.levelTriggered = true
	return st
}

func (st *SpdyStream) writeDataFrameHeader(dataLength uint64, forceWrite bool) bool {
	header := SerializeDataFrameHeader(dataLength)
	canWrite := st.canWriteNewDataAfterData(uint64(len(header)))
	if !canWrite && !forceWrite {
		return false
	}
	offset := st.sendBuffer.streamOffset
	st.unackedFrameHeadersOffsets.add(offset, offset+uint64(len(header)))
	if canWrite {
		st.writeMemSlices([][]byte{header}, false, false)
	} else {
		st.WriteOrBufferData(header, false)
	}
	return true
}

// The CONNECT client normally has no packet acknowledgement listener.
type streamAckListener interface {
	onPacketAcked(bytes int32, ackDelayTime time.Duration)
	onPacketRetransmitted(bytes int32)
}

func (st *SpdyStream) onNewDataAcked(offset, dataLength, newlyAckedLength uint64, _ time.Time, ackDelayTime time.Duration, _ bool) {
	newlyAckedHeaderLength := st.getNumFrameHeadersInInterval(offset, dataLength)
	st.unackedFrameHeadersOffsets.difference(offset, offset+dataLength)
	if st.ackListener != nil {
		st.ackListener.onPacketAcked(int32(newlyAckedLength-newlyAckedHeaderLength), ackDelayTime)
	}
}

func (st *SpdyStream) onStreamFrameRetransmitted(offset, dataLength uint64, finRetransmitted bool) {
	st.Stream.onStreamFrameRetransmitted(offset, dataLength, finRetransmitted)
	retransmittedHeaderLength := st.getNumFrameHeadersInInterval(offset, dataLength)
	if st.ackListener != nil {
		st.ackListener.onPacketRetransmitted(int32(dataLength - retransmittedHeaderLength))
	}
}

func (st *SpdyStream) getNumFrameHeadersInInterval(offset, dataLength uint64) uint64 {
	var headerAckedLength uint64
	newlyAcked := intervalSet{{offset, offset + dataLength}}
	newlyAcked.intersection(st.unackedFrameHeadersOffsets)
	for _, part := range newlyAcked {
		headerAckedLength += part.length()
	}
	return headerAckedLength
}
