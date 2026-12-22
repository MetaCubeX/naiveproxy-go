// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_session.{h,cc} in NaiveProxy v154.0.8037.49-5.

package http

import (
	"sort"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/base"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

const (
	maxFrameChunkSize            = 16*1024 - wire.DataFrameMinimumSize
	defaultInitialWindowSize     = 65535
	initialMaxConcurrentStreams  = 100
	YieldAfterBytesRead          = 32 * 1024
	YieldAfterDuration           = 20 * time.Millisecond
	firstStreamID                = 1
	lastStreamID                 = 0x7fffffff
	sessionMaxQueuedCappedFrames = 10000
	connectionAtRiskOfLossTime   = 10 * time.Second

	readBufferSize                 = 8 * 1024
	hungInterval                   = 10 * time.Second
	maxConcurrentStreamLimit       = 256
	timeToBufferSmallWindowUpdates = 5 * time.Second
)

// The SETTINGS defaults used by IsSpdySettingAtDefaultInitialValue are
// distinct from the receive windows configured by HttpNetworkSession.
const (
	defaultInitialHeaderTableSize   uint32 = 4096
	defaultInitialEnablePush        uint32 = 1
	defaultInitialInitialWindowSize uint32 = 65535
	defaultInitialMaxFrameSize      uint32 = 16384
)

func isSpdySettingAtDefaultInitialValue(settingID decoder.SettingsParameter, value uint32) bool {
	switch settingID {
	case decoder.HeaderTableSize:
		return value == defaultInitialHeaderTableSize
	case decoder.EnablePush:
		return value == defaultInitialEnablePush
	case decoder.MaxConcurrentStreams:
		return false
	case decoder.InitialWindowSize:
		return value == defaultInitialInitialWindowSize
	case decoder.MaxFrameSize:
		return value == defaultInitialMaxFrameSize
	case decoder.MaxHeaderListSize:
		return false
	case wire.EnableConnectProtocol:
		return value == 0
	default:
		return false
	}
}

func mapFramerErrorToNetError(err wire.SpdyFramerError) netbase.NetError {
	switch err {
	case wire.SPDY_NO_ERROR:
		return netbase.OK
	case wire.SPDY_INVALID_CONTROL_FRAME:
		return netbase.ERR_HTTP2_PROTOCOL_ERROR
	case wire.SPDY_CONTROL_PAYLOAD_TOO_LARGE:
		return netbase.ERR_HTTP2_FRAME_SIZE_ERROR
	case wire.SPDY_DECOMPRESS_FAILURE,
		wire.SPDY_HPACK_INDEX_VARINT_ERROR,
		wire.SPDY_HPACK_NAME_LENGTH_VARINT_ERROR,
		wire.SPDY_HPACK_VALUE_LENGTH_VARINT_ERROR,
		wire.SPDY_HPACK_NAME_TOO_LONG,
		wire.SPDY_HPACK_VALUE_TOO_LONG,
		wire.SPDY_HPACK_NAME_HUFFMAN_ERROR,
		wire.SPDY_HPACK_VALUE_HUFFMAN_ERROR,
		wire.SPDY_HPACK_MISSING_DYNAMIC_TABLE_SIZE_UPDATE,
		wire.SPDY_HPACK_INVALID_INDEX,
		wire.SPDY_HPACK_INVALID_NAME_INDEX,
		wire.SPDY_HPACK_DYNAMIC_TABLE_SIZE_UPDATE_NOT_ALLOWED,
		wire.SPDY_HPACK_INITIAL_DYNAMIC_TABLE_SIZE_UPDATE_IS_ABOVE_LOW_WATER_MARK,
		wire.SPDY_HPACK_DYNAMIC_TABLE_SIZE_UPDATE_IS_ABOVE_ACKNOWLEDGED_SETTING,
		wire.SPDY_HPACK_TRUNCATED_BLOCK,
		wire.SPDY_HPACK_FRAGMENT_TOO_LONG,
		wire.SPDY_HPACK_COMPRESSED_HEADER_SIZE_EXCEEDS_LIMIT:
		return netbase.ERR_HTTP2_COMPRESSION_ERROR
	case wire.SPDY_STOP_PROCESSING:
		return netbase.ERR_HTTP2_COMPRESSION_ERROR
	case wire.SPDY_INVALID_PADDING:
		return netbase.ERR_HTTP2_PROTOCOL_ERROR
	case wire.SPDY_INVALID_DATA_FRAME_FLAGS:
		return netbase.ERR_HTTP2_PROTOCOL_ERROR
	case wire.SPDY_UNEXPECTED_FRAME:
		return netbase.ERR_HTTP2_PROTOCOL_ERROR
	case wire.SPDY_INTERNAL_FRAMER_ERROR:
		return netbase.ERR_HTTP2_PROTOCOL_ERROR
	case wire.SPDY_INVALID_CONTROL_FRAME_SIZE:
		return netbase.ERR_HTTP2_FRAME_SIZE_ERROR
	case wire.SPDY_INVALID_STREAM_ID:
		return netbase.ERR_HTTP2_PROTOCOL_ERROR
	case wire.SPDY_OVERSIZED_PAYLOAD:
		return netbase.ERR_HTTP2_FRAME_SIZE_ERROR
	default:
		return netbase.ERR_HTTP2_PROTOCOL_ERROR
	}
}

func mapNetErrorToGoAwayStatus(err netbase.NetError) decoder.ErrorCode {
	switch err {
	case netbase.OK:
		return decoder.NoError
	case netbase.ERR_HTTP2_PROTOCOL_ERROR:
		return decoder.ProtocolError
	case netbase.ERR_HTTP2_FLOW_CONTROL_ERROR:
		return decoder.FlowControlError
	case netbase.ERR_HTTP2_FRAME_SIZE_ERROR:
		return decoder.FrameSizeError
	case netbase.ERR_HTTP2_COMPRESSION_ERROR:
		return decoder.CompressionError
	case netbase.ERR_HTTP2_INADEQUATE_TRANSPORT_SECURITY:
		return decoder.InadequateSecurity
	default:
		return decoder.ProtocolError
	}
}

type availabilityState uint8

const (
	available availabilityState = iota
	goingAway
	draining
)

type readState uint8

const (
	readStateDoRead readState = iota
	readStateDoReadComplete
)

type writeState uint8

const (
	writeStateIdle writeState = iota
	writeStateDoWrite
	writeStateDoWriteComplete
)

// spdySession takes ownership of an already-negotiated HTTP/2 connection.
// The client's task runner owns both pumps and all posted callbacks.
type spdySession struct {
	inIOLoop                  bool
	spdySessionKey            SpdySessionKey
	pool                      *spdySessionPool
	httpServerProperties      *serverproperties.ServerProperties
	socket                    ssl.ClientSocket
	readBuffer                *[readBufferSize]byte
	streamHiWaterMark         uint32
	pendingCreateStreamQueues streamQueues
	activeStreams             map[uint32]*spdyStream
	createdStreams            map[*spdyStream]struct{}

	writeQueue             spdyWriteQueue
	inFlightWrite          *spdy.Buffer
	inFlightWriteFrameType decoder.FrameType
	inFlightWriteFrameSize int
	inFlightWriteStream    *spdyStream

	bufferedSpdyFramer       *spdy.BufferedFramer
	availabilityState        availabilityState
	readState                readState
	writeState               writeState
	errorOnClose             error
	errorOnUnavailable       error
	initialSettings          wire.SettingsMap
	deprecateHTTP2Priorities bool
	settingsFrameReceived    bool
	maxConcurrentStreams     int

	pingInFlight         bool
	nextPingID           uint64
	lastReadTime         time.Time
	checkPingStatusTimer *base.DelayedTaskHandle

	sessionSendWindowSize          int
	sessionMaxRecvWindowSize       int
	sessionRecvWindowSize          int
	sessionUnackedRecvWindowBytes  int
	lastRecvWindowUpdate           time.Time
	streamInitialSendWindowSize    int
	maxHeaderTableSize             uint32
	streamMaxRecvWindowSize        int
	streamSendUnstallQueue         sendStallQueues
	supportWebsocket               bool
	timeFunc                       func() time.Time
	priorityDependencyState        spdy.PriorityDependencies
	acceptCHEntriesReceivedViaALPS map[url.SchemeHostPort]string

	runner interface {
		PostTask(func()) bool
		PostCancelableDelayedTask(func(), time.Duration) *base.DelayedTaskHandle
	}
	transportClosed bool
	drainTimer      *base.DelayedTaskHandle
}

type streamQueues [netbase.NumPriorities]base.CircularDeque[*spdyStreamRequest]
type sendStallQueues [netbase.NumPriorities]base.CircularDeque[uint32]

func newSpdySession(spdySessionKey SpdySessionKey, httpServerProperties *serverproperties.ServerProperties,
	sessionMaxRecvWindowSize int, initialSettings wire.SettingsMap) *spdySession {
	timeFunc := base.TimeTicksNow
	s := &spdySession{
		spdySessionKey:              spdySessionKey,
		httpServerProperties:        httpServerProperties,
		streamHiWaterMark:           firstStreamID,
		initialSettings:             initialSettings,
		maxConcurrentStreams:        initialMaxConcurrentStreams,
		lastReadTime:                timeFunc(),
		sessionMaxRecvWindowSize:    sessionMaxRecvWindowSize,
		lastRecvWindowUpdate:        base.TimeTicksNow(),
		streamInitialSendWindowSize: defaultInitialWindowSize,
		maxHeaderTableSize:          initialSettings[decoder.HeaderTableSize],
		streamMaxRecvWindowSize:     int(initialSettings[decoder.InitialWindowSize]),
		timeFunc:                    timeFunc,
		nextPingID:                  1,
		activeStreams:               make(map[uint32]*spdyStream),
		createdStreams:              make(map[*spdyStream]struct{}),
	}
	return s
}

// Detach the TLS socket while still on the network sequence. Only the
// underlying host Close may block behind another proxy.
func (s *spdySession) destroy() {
	if s.transportClosed {
		return
	}
	base.Check(!s.inIOLoop, "SpdySession destroyed during I/O")
	s.transportClosed = true
	s.drainTimer.CancelTask()
	_ = s.socket.Close()
}

func (s *spdySession) initializeWithSocket(streamSocket ssl.ClientSocket, pool *spdySessionPool) {
	s.socket = streamSocket
	s.initializeInternal(pool)
}

func (s *spdySession) isActive() bool {
	return len(s.activeStreams) != 0 || len(s.createdStreams) != 0
}

func (s *spdySession) isSendStalled() bool { return s.sessionSendWindowSize == 0 }

func (s *spdySession) parseAlps() error {
	data := s.socket.PeerApplicationSettings()
	if data == nil {
		return nil
	}
	alpsDecoder := spdy.NewAlpsDecoder()
	code := alpsDecoder.Decode(data)
	if code != spdy.AlpsNoError {
		s.doDrainSession(netbase.ERR_HTTP2_PROTOCOL_ERROR,
			base.StrCat([]string{"Error parsing ALPS: ", base.NumberToString(int(code))}))
		return netbase.ERR_HTTP2_PROTOCOL_ERROR
	}
	for _, setting := range alpsDecoder.GetSettings().InOrder() {
		s.handleSetting(setting.Parameter, setting.Value)
	}
	for _, entry := range alpsDecoder.GetAcceptCH() {
		schemeHostPort := url.SchemeHostPortFromURL(url.NewGURL(entry.Origin))
		serialized := schemeHostPort.Serialize()
		if serialized == "" || entry.Origin != serialized {
			continue
		}
		if s.acceptCHEntriesReceivedViaALPS == nil {
			s.acceptCHEntriesReceivedViaALPS = make(map[url.SchemeHostPort]string)
		}
		if _, exists := s.acceptCHEntriesReceivedViaALPS[schemeHostPort]; !exists {
			s.acceptCHEntriesReceivedViaALPS[schemeHostPort] = entry.Value
		}
	}
	return nil
}

func (s *spdySession) enqueueStreamWrite(stream *spdyStream, frameType decoder.FrameType, producer spdy.BufferProducer) {
	s.enqueueWrite(stream.priority, frameType, producer, stream)
}

func (s *spdySession) confirmHandshake() error {
	if s.availabilityState == goingAway {
		return netbase.ERR_FAILED
	}
	if s.availabilityState == draining {
		return netbase.ERR_CONNECTION_CLOSED
	}
	// SSLClientSocketImpl::ConfirmHandshake returns OK outside TLS early
	// data. Proxy sockets do not enable 0-RTT, including TLS False Start.
	return nil
}

func (s *spdySession) createHeaders(streamID uint32, priority netbase.RequestPriority, flags byte, block *common.HttpHeaderBlock) []byte {
	stream := s.activeStreams[streamID]
	base.Check(stream != nil, "HEADERS for inactive SpdyStream")
	base.Check(stream.streamID == streamID, "HEADERS for inactive SpdyStream")

	s.maybeSendPrefacePing()
	spdyPriority := spdy.ConvertRequestPriorityToSpdyPriority(priority)
	hasPriority := true
	var weight int
	var parentStreamID uint32
	var exclusive bool
	s.priorityDependencyState.OnStreamCreation(streamID, spdyPriority, &parentStreamID, &weight, &exclusive)

	headers := wire.NewHeadersIR(streamID, block)
	headers.HasPriority = hasPriority
	headers.Weight = weight
	headers.ParentStreamID = parentStreamID
	headers.Exclusive = exclusive
	headers.Fin = flags&decoder.FlagEndStream != 0
	return s.bufferedSpdyFramer.SerializeFrame(headers)
}

func (s *spdySession) createDataBuffer(streamID uint32, data []byte, flags byte) *spdy.Buffer {
	if s.availabilityState == draining {
		return nil
	}
	stream := s.activeStreams[streamID]
	base.Check(stream != nil, "DATA for inactive SpdyStream")
	base.Check(stream.streamID == streamID, "DATA for inactive SpdyStream")

	effectiveLen := len(data)
	if effectiveLen > maxFrameChunkSize {
		effectiveLen = maxFrameChunkSize
	}
	sendStalledByStream := stream.sendWindowSize <= 0
	sendStalledBySession := s.isSendStalled()
	if sendStalledByStream {
		stream.sendStalledByFlowControl = true
		s.queueSendStalledStream(stream)
		return nil
	}
	if effectiveLen > stream.sendWindowSize {
		effectiveLen = stream.sendWindowSize
	}
	if sendStalledBySession {
		stream.sendStalledByFlowControl = true
		s.queueSendStalledStream(stream)
		return nil
	}
	if effectiveLen > s.sessionSendWindowSize {
		effectiveLen = s.sessionSendWindowSize
	}
	if effectiveLen < len(data) {
		flags &^= decoder.FlagEndStream
	}
	if effectiveLen > 0 {
		s.maybeSendPrefacePing()
	}
	frame := s.bufferedSpdyFramer.CreateDataFrame(streamID, data[:effectiveLen], flags)
	dataBuffer := spdy.NewBufferFromFrame(frame)
	if effectiveLen != 0 {
		s.decreaseSendWindowSize(effectiveLen)
		dataBuffer.AddConsumeCallback(func(consumeSize int, consumeSource spdy.ConsumeSource) {
			s.onWriteBufferConsumed(effectiveLen, consumeSize, consumeSource)
		})
	}
	return dataBuffer
}

func (s *spdySession) updateStreamPriority(stream *spdyStream, oldPriority, newPriority netbase.RequestPriority) {
	s.writeQueue.changePriorityOfWritesForStream(stream, oldPriority, newPriority)
	streamID := stream.streamID
	if streamID == 0 {
		return
	}
	// kAvoidH2Reprioritization is disabled in this revision.
	updates := s.priorityDependencyState.OnStreamUpdate(streamID, spdy.ConvertRequestPriorityToSpdyPriority(newPriority))
	for _, u := range updates {
		s.enqueuePriorityFrame(u.ID, u.ParentStreamID, u.Weight, u.Exclusive)
	}
}

func (s *spdySession) closeActiveStream(streamID uint32, status error) {
	stream := s.activeStreams[streamID]
	if stream == nil {
		return
	}
	s.closeActiveStreamIterator(stream, status)
}

func (s *spdySession) closeCreatedStream(stream *spdyStream, status error) {
	if _, created := s.createdStreams[stream]; !created {
		return
	}
	s.closeCreatedStreamIterator(stream, status)
}

func (s *spdySession) resetStream(streamID uint32, err error) {
	stream := s.activeStreams[streamID]
	if stream == nil {
		return
	}
	s.resetStreamIterator(stream, err)
}

func (s *spdySession) isStreamActive(streamID uint32) bool {
	return s.activeStreams[streamID] != nil
}

func (s *spdySession) getSSLInfo(info *ssl.Info) bool {
	return s.socket.GetSSLInfo(info)
}

func (s *spdySession) GetAcceptCHViaALPS(schemeHostPort url.SchemeHostPort) string {
	return s.acceptCHEntriesReceivedViaALPS[schemeHostPort]
}

func (s *spdySession) sendStreamWindowUpdate(streamID, deltaWindowSize uint32) {
	stream := s.activeStreams[streamID]
	base.Check(stream != nil, "WINDOW_UPDATE for inactive SpdyStream")
	base.Check(stream.streamID == streamID, "WINDOW_UPDATE for wrong SpdyStream")
	s.sendWindowUpdateFrame(streamID, deltaWindowSize, stream.priority)
}

func (s *spdySession) closeSessionOnError(err netbase.NetError, description string) {
	s.doDrainSession(err, description)
}

func (s *spdySession) makeUnavailable(err error) {
	if s.availabilityState == available {
		s.availabilityState = goingAway
		s.errorOnUnavailable = err
		s.pool.makeSessionUnavailable(s)
	}
}

func (s *spdySession) startGoingAway(last uint32, err error) {
	for {
		pendingRequest := s.getNextPendingStreamRequest()
		if pendingRequest == nil {
			break
		}
		pendingRequest.onRequestCompleteFailure(err)
	}
	for _, stream := range s.activeInOrder() {
		if stream.streamID > last && s.isStreamActive(stream.streamID) {
			s.closeActiveStreamIterator(stream, err)
		}
	}
	for stream := range s.createdStreams {
		s.closeCreatedStreamIterator(stream, err)
	}
	s.writeQueue.removePendingWritesForStreamsAfter(last)
	s.maybeFinishGoingAway()
}

func (s *spdySession) maybeFinishGoingAway() {
	if len(s.activeStreams) == 0 && len(s.createdStreams) == 0 && s.availabilityState == goingAway {
		s.doDrainSession(netbase.OK, "Finished going away")
	}
}

func (s *spdySession) hasAcceptableTransportSecurity() bool {
	var info ssl.Info
	base.Check(s.getSSLInfo(&info), "SpdySession: missing SSL info")
	if ssl.ConnectionStatusToVersion(info.ConnectionStatus) < ssl.ConnectionVersionTLS12 {
		return false
	}
	if !ssl.IsTLSCipherSuiteAllowedByHTTP2(ssl.ConnectionStatusToCipherSuite(info.ConnectionStatus)) {
		return false
	}
	return true
}

func (s *spdySession) initializeInternal(pool *spdySessionPool) {
	base.Check(!s.inIOLoop, "SpdySession initialized during I/O")
	s.sessionSendWindowSize = defaultInitialWindowSize
	s.sessionRecvWindowSize = defaultInitialWindowSize
	s.bufferedSpdyFramer = spdy.NewBufferedFramer(s.initialSettings[decoder.MaxHeaderListSize], s.timeFunc)
	s.bufferedSpdyFramer.SetVisitor(s)
	s.bufferedSpdyFramer.UpdateHeaderDecoderTableSize(s.maxHeaderTableSize)
	s.sendInitialData()
	s.pool = pool

	// Bootstrap the read loop after the preface write has been posted.
	s.runner.PostTask(func() { s.pumpReadLoop(readStateDoRead, 0, nil) })
}

func (s *spdySession) tryCreateStream(request *spdyStreamRequest) (*spdyStream, error) {
	if s.availabilityState == goingAway {
		return nil, netbase.ERR_FAILED
	}
	if s.availabilityState == draining {
		return nil, netbase.ERR_CONNECTION_CLOSED
	}
	if len(s.activeStreams)+len(s.createdStreams) < s.maxConcurrentStreams {
		return s.createStream(request)
	}

	priority := request.priority
	base.Check(priority >= netbase.MinimumPriority, "invalid SpdyStreamRequest priority")
	base.Check(priority <= netbase.MaximumPriority, "invalid SpdyStreamRequest priority")
	s.pendingCreateStreamQueues[priority].PushBack(request)
	return nil, netbase.ERR_IO_PENDING
}

func (s *spdySession) createStream(request *spdyStreamRequest) (*spdyStream, error) {
	if s.availabilityState == goingAway {
		return nil, netbase.ERR_FAILED
	}
	if s.availabilityState == draining {
		return nil, netbase.ERR_CONNECTION_CLOSED
	}
	if !s.socket.IsConnected() {
		s.doDrainSessionAsync(netbase.ERR_CONNECTION_CLOSED, "Tried to create SPDY stream for a closed socket connection.")
		return nil, netbase.ERR_CONNECTION_CLOSED
	}

	stream := newSpdyStream(s, request.priority, s.streamInitialSendWindowSize, s.streamMaxRecvWindowSize)
	s.insertCreatedStream(stream)
	return stream, nil
}

func (s *spdySession) cancelStreamRequest(request *spdyStreamRequest) bool {
	priority := request.priority
	base.Check(priority >= netbase.MinimumPriority, "invalid SpdyStreamRequest priority")
	base.Check(priority <= netbase.MaximumPriority, "invalid SpdyStreamRequest priority")
	queue := &s.pendingCreateStreamQueues[priority]
	for i := 0; i < queue.Size(); i++ {
		if queue.At(i) == request {
			queue.Erase(i)
			return true
		}
	}
	return false
}

func (s *spdySession) getNextPendingStreamRequest() *spdyStreamRequest {
	for i := netbase.MaximumPriority; i >= netbase.MinimumPriority; i-- {
		queue := &s.pendingCreateStreamQueues[i]
		if queue.Empty() {
			continue
		}
		pendingRequest := queue.Front()
		queue.PopFront()
		base.Check(pendingRequest != nil, "missing pending SpdyStreamRequest")
		return pendingRequest
	}
	return nil
}

func (s *spdySession) processPendingStreamRequests() {
	// Retain the size_t subtraction: when SETTINGS lowers the limit
	// below the number of streams, post all waiters. CompleteStreamRequest
	// rechecks the limit and can queue them again.
	maxRequestsToProcess := uint(s.maxConcurrentStreams) - uint(len(s.activeStreams)+len(s.createdStreams))
	for i := uint(0); i < maxRequestsToProcess; i++ {
		pendingRequest := s.getNextPendingStreamRequest()
		if pendingRequest == nil {
			break
		}
		generation := pendingRequest.generation
		s.runner.PostTask(func() { s.completeStreamRequest(pendingRequest, generation) })
	}
}

// A *spdyStream obtained from the active map or created set corresponds to
// the iterator overloads. Closing a stream can release queued buffers.
func (s *spdySession) closeActiveStreamIterator(stream *spdyStream, status error) {
	delete(s.activeStreams, stream.streamID)
	s.priorityDependencyState.OnStreamDestruction(stream.streamID)
	s.deleteStream(stream, status)
	if len(s.activeStreams) == 0 && len(s.createdStreams) == 0 {
		s.maybeFinishGoingAway()
	}
}

func (s *spdySession) closeCreatedStreamIterator(stream *spdyStream, status error) {
	delete(s.createdStreams, stream)
	s.deleteStream(stream, status)
}

func (s *spdySession) resetStreamIterator(stream *spdyStream, err error) {
	errorCode := decoder.ProtocolError
	if err == netbase.ERR_FAILED {
		errorCode = decoder.InternalError
	} else if err == netbase.ERR_ABORTED {
		errorCode = decoder.Cancel
	} else if err == netbase.ERR_HTTP2_FLOW_CONTROL_ERROR {
		errorCode = decoder.FlowControlError
	} else if err == netbase.ERR_TIMED_OUT {
		errorCode = decoder.RefusedStream
	} else if err == netbase.ERR_HTTP2_STREAM_CLOSED {
		errorCode = decoder.StreamClosed
	}
	streamID := stream.streamID
	priority := stream.priority
	s.enqueueResetStreamFrame(streamID, priority, errorCode)
	stream = s.activeStreams[streamID]
	if stream == nil {
		return
	}
	s.closeActiveStreamIterator(stream, err)
}

func (s *spdySession) enqueueResetStreamFrame(id uint32, priority netbase.RequestPriority, code decoder.ErrorCode) {
	rstFrame := s.bufferedSpdyFramer.CreateRstStream(id, code)
	if s.sessionSendWindowSize >= 72 {
		const nonPaddingSize = wire.DataFrameMinimumSize + wire.RstStreamFrameSize
		n, err := base.RandIntInclusive(nil, 48, 72)
		if err != nil {
			s.abort(err)
			return
		}
		paddingLength := n - nonPaddingSize
		expectedLength := nonPaddingSize + paddingLength
		builder := wire.NewFrameBuilder(expectedLength)
		builder.BeginNewFrameWithLength(decoder.Data, decoder.FlagEndStream|decoder.FlagPadded, id, paddingLength)
		builder.WriteUInt8(byte(paddingLength - 1))
		padding := make([]byte, paddingLength-1)
		builder.WriteBytes(padding)
		builder.BeginNewFrameWithLength(decoder.RstStream, 0, id, 4)
		builder.WriteUInt32(uint32(code))
		rstFrame = builder.Take()
		s.decreaseSendWindowSize(paddingLength)
	}
	s.enqueueSessionWrite(priority, decoder.RstStream, rstFrame)
}

func (s *spdySession) enqueuePriorityFrame(streamID, dependencyID uint32, weight int, exclusive bool) {
	frame := s.bufferedSpdyFramer.CreatePriority(streamID, dependencyID, weight, exclusive)
	s.enqueueWrite(netbase.Highest, decoder.Priority, spdy.NewSimpleBufferProducer(spdy.NewBufferFromFrame(frame)), nil)
}

func (s *spdySession) getNewStreamID() uint32 {
	base.Check(s.streamHiWaterMark <= lastStreamID, "exhausted SpdyStream IDs")
	id := s.streamHiWaterMark
	s.streamHiWaterMark += 2
	return id
}

func (s *spdySession) enqueueSessionWrite(priority netbase.RequestPriority, frameType decoder.FrameType, frame []byte) {
	if s.writeQueue.numQueuedCappedFrames > sessionMaxQueuedCappedFrames {
		s.doDrainSessionAsync(netbase.ERR_CONNECTION_CLOSED, "Exceeded max queued capped frames")
		return
	}
	buffer := spdy.NewBufferFromFrame(frame)
	s.enqueueWrite(priority, frameType, spdy.NewSimpleBufferProducer(buffer), nil)
}

func (s *spdySession) enqueueWrite(priority netbase.RequestPriority, frameType decoder.FrameType, producer spdy.BufferProducer, stream *spdyStream) {
	if s.availabilityState == draining {
		producer.Discard()
		return
	}
	s.writeQueue.enqueue(priority, frameType, producer, stream)
	s.maybePostWriteLoop()
}

func (s *spdySession) insertCreatedStream(stream *spdyStream) {
	base.Check(stream.streamID == 0, "new SpdyStream already has an ID")
	_, exists := s.createdStreams[stream]
	base.Check(!exists, "duplicate created SpdyStream")
	s.createdStreams[stream] = struct{}{}
}

func (s *spdySession) activateCreatedStream(stream *spdyStream) *spdyStream {
	base.Check(stream.streamID == 0, "SpdyStream already activated")
	_, created := s.createdStreams[stream]
	base.Check(created, "missing created SpdyStream")
	stream.streamID = s.getNewStreamID()
	delete(s.createdStreams, stream)
	return stream
}

func (s *spdySession) insertActivatedStream(stream *spdyStream) {
	streamID := stream.streamID
	base.Check(streamID != 0, "invalid active SpdyStream ID")
	base.Check(s.activeStreams[streamID] == nil, "invalid active SpdyStream ID")
	s.activeStreams[streamID] = stream
}

func (s *spdySession) deleteStream(st *spdyStream, err error) {
	if s.inFlightWriteStream == st {
		s.inFlightWriteStream = nil
	}
	s.writeQueue.removePendingWritesForStream(st)
	st.onClose(err)
	if s.availabilityState == available {
		s.processPendingStreamRequests()
	}
}

func (s *spdySession) doDrainSession(err error, description string) {
	if s.availabilityState == draining {
		return
	}
	if err == netbase.OK {
		err = nil
	}
	s.makeUnavailable(err)
	if err == netbase.ERR_HTTP_1_1_REQUIRED {
		pair := s.spdySessionKey.HostPortPair
		s.httpServerProperties.SetHTTP11Required(url.NewSchemeHostPort("https", pair.Host, pair.Port), s.spdySessionKey.NetworkAnonymizationKey)
	}

	// A failure of the host socket itself has no writable peer.
	if code, ok := err.(netbase.NetError); ok &&
		code != netbase.ERR_ABORTED && code != netbase.ERR_NETWORK_CHANGED &&
		code != netbase.ERR_SOCKET_NOT_CONNECTED && code != netbase.ERR_HTTP_1_1_REQUIRED &&
		code != netbase.ERR_CONNECTION_CLOSED && code != netbase.ERR_CONNECTION_RESET {
		goawayIR := wire.NewGoAwayIR(0, mapNetErrorToGoAwayStatus(code), description)
		frame := s.bufferedSpdyFramer.SerializeFrame(goawayIR)
		s.enqueueSessionWrite(netbase.Highest, decoder.GoAway, frame)
	}

	s.availabilityState = draining
	s.errorOnClose = err
	if err != nil {
		s.startGoingAway(0, err)
	}
	s.maybePostWriteLoop()
	s.onDrain()
}

func (s *spdySession) doDrainSessionAsync(err netbase.NetError, description string) {
	// Unmap immediately, but let any stream using the session finish its
	// callback. DoDrainSession ignores a second drain or a prior read error.
	s.makeUnavailable(err)
	s.runner.PostTask(func() { s.doDrainSession(err, description) })
}

func (s *spdySession) completeStreamRequest(pendingRequest *spdyStreamRequest, generation uint64) {
	if pendingRequest.generation != generation {
		return
	}

	stream, rv := s.tryCreateStream(pendingRequest)
	if rv == nil {
		pendingRequest.onRequestCompleteSuccess(stream)
		return
	}
	if rv != netbase.ERR_IO_PENDING {
		pendingRequest.onRequestCompleteFailure(rv)
	}
}

// ActiveStreamMap is a std::map keyed by stream ID. Both a SETTINGS
// window change and a GOAWAY can synchronously enqueue further writes.
func (s *spdySession) activeInOrder() []*spdyStream {
	streams := make([]*spdyStream, 0, len(s.activeStreams))
	for _, st := range s.activeStreams {
		streams = append(streams, st)
	}
	sort.Slice(streams, func(i, j int) bool { return streams[i].streamID < streams[j].streamID })
	return streams
}
