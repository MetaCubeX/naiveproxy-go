// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_stream.{h,cc} in NaiveProxy v154.0.8037.49-5.

package http

import (
	"time"

	"github.com/metacubex/naiveproxy-go/internal/base"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

type spdySendStatus int32

const (
	moreDataToSend spdySendStatus = iota
	noMoreDataToSend
)

// spdyStreamDelegate receives stream events until OnClose detaches it.
type spdyStreamDelegate interface {
	OnHeadersSent()
	OnHeadersReceived(*common.HttpHeaderBlock)
	OnDataReceived(*spdy.Buffer)
	OnDataSent()
	OnTrailers(*common.HttpHeaderBlock)
	OnClose(error)
}

type shouldRequeueStream uint8

const (
	requeue shouldRequeueStream = iota
	doNotRequeue
)

type streamState uint8

const (
	stateIdle streamState = iota
	stateOpen
	stateHalfClosedLocal
	stateHalfClosedRemote
	stateReservedRemote // Push is disabled, but this value precedes STATE_CLOSED.
	stateClosed
)

type responseState uint8

const (
	readyForHeaders responseState = iota
	readyForDataOrTrailers
	trailersReceived
)

// spdyStream is the bidirectional SpdyStream used by proxy tunnels.
type spdyStream struct {
	streamID uint32
	priority netbase.RequestPriority

	sendStalledByFlowControl bool
	sendWindowSize           int
	maxRecvWindowSize        int
	recvWindowSize           int
	unackedRecvWindowBytes   int
	lastRecvWindowUpdate     time.Time

	session  *spdySession
	delegate spdyStreamDelegate

	requestHeaders    *common.HttpHeaderBlock
	pendingSendData   *netbase.DrainableIOBuffer
	pendingSendStatus spdySendStatus
	responseHeaders   *common.HttpHeaderBlock
	responseState     responseState
	ioState           streamState
	closeErr          error
}

// A HEADERS write waits for activation so the stream ID and HPACK
// encoder state are assigned in wire order.
type headersBufferProducer struct {
	stream *spdyStream
}

func (p *headersBufferProducer) ProduceBuffer() *spdy.Buffer {
	stream := p.stream
	p.stream = nil
	return spdy.NewBufferFromFrame(stream.produceHeadersFrame())
}

func (p *headersBufferProducer) Discard() {
	// No encoded buffer or reserved flow-control credit exists yet.
	p.stream = nil
}

func newSpdyStream(session *spdySession, priority netbase.RequestPriority, initialSendWindowSize, maxRecvWindowSize int) *spdyStream {
	return &spdyStream{
		priority:             priority,
		sendWindowSize:       initialSendWindowSize,
		maxRecvWindowSize:    maxRecvWindowSize,
		recvWindowSize:       maxRecvWindowSize,
		lastRecvWindowUpdate: base.TimeTicksNow(),
		session:              session,
	}
}

func (st *spdyStream) SetDelegate(delegate spdyStreamDelegate) {
	base.Check(st.delegate == nil, "invalid SpdyStream delegate")
	base.Check(delegate != nil, "invalid SpdyStream delegate")
	st.delegate = delegate
	base.Check(st.ioState == stateIdle || st.ioState == stateReservedRemote, "cannot attach a delegate to an active SpdyStream")
}

func (st *spdyStream) produceHeadersFrame() []byte {
	base.Check(st.ioState == stateIdle, "SpdyStream HEADERS produced outside activation")
	base.Check(st.requestHeaders != nil, "SpdyStream HEADERS produced outside activation")
	base.Check(st.streamID > 0, "SpdyStream HEADERS produced outside activation")
	var flags byte
	if st.pendingSendStatus == noMoreDataToSend {
		flags = decoder.FlagEndStream
	}
	frame := st.session.createHeaders(st.streamID, st.priority, flags, st.requestHeaders)
	st.requestHeaders = nil
	return frame
}

func (st *spdyStream) SetPriority(priority netbase.RequestPriority) {
	if st.priority == priority {
		return
	}
	// A Go reference can outlive the stream's registration in the session.
	if st.isClosed() {
		return
	}
	st.session.updateStreamPriority(st, st.priority, priority)
	st.priority = priority
}

func (st *spdyStream) adjustSendWindowSize(delta int) bool {
	if st.isClosed() {
		return true
	}
	if delta > 0 {
		if st.sendWindowSize > decoder.MaximumWindowSize-delta {
			return false
		}
	}
	st.sendWindowSize += delta
	st.possiblyResumeIfSendStalled()
	return true
}

func (st *spdyStream) onWriteBufferConsumed(framePayloadSize, consumeSize int, consumeSource spdy.ConsumeSource) {
	if consumeSource == spdy.Discard {
		remainingPayloadBytes := consumeSize
		if remainingPayloadBytes > framePayloadSize {
			remainingPayloadBytes = framePayloadSize
		}
		st.increaseSendWindowSize(remainingPayloadBytes)
	}
}

func (st *spdyStream) increaseSendWindowSize(deltaWindowSize int) {
	if !st.adjustSendWindowSize(deltaWindowSize) {
		st.session.resetStream(st.streamID, netbase.ERR_HTTP2_FLOW_CONTROL_ERROR)
	}
}

func (st *spdyStream) decreaseSendWindowSize(deltaWindowSize int) {
	if st.isClosed() {
		return
	}
	st.sendWindowSize -= deltaWindowSize
}

func (st *spdyStream) onReadBufferConsumed(consumeSize int, _ spdy.ConsumeSource) {
	st.increaseRecvWindowSize(consumeSize)
}

func (st *spdyStream) increaseRecvWindowSize(delta int) {
	if !st.session.isStreamActive(st.streamID) {
		return
	}
	st.recvWindowSize += delta
	st.unackedRecvWindowBytes += delta
	elapsed := base.TimeTicksNow().Sub(st.lastRecvWindowUpdate)
	if st.unackedRecvWindowBytes > st.maxRecvWindowSize/2 || elapsed >= timeToBufferSmallWindowUpdates {
		st.lastRecvWindowUpdate = base.TimeTicksNow()
		st.session.sendStreamWindowUpdate(st.streamID, uint32(st.unackedRecvWindowBytes))
		if st.isClosed() {
			return
		}
		st.unackedRecvWindowBytes = 0
	}
}

func (st *spdyStream) decreaseRecvWindowSize(delta int) {
	if delta > st.recvWindowSize-st.unackedRecvWindowBytes {
		st.session.resetStream(st.streamID, netbase.ERR_HTTP2_FLOW_CONTROL_ERROR)
		return
	}
	st.recvWindowSize -= delta
}

func (st *spdyStream) onHeadersReceived(responseHeaders *common.HttpHeaderBlock) {
	switch st.responseState {
	case readyForHeaders:
		it := responseHeaders.Find(wire.HTTP2StatusHeader)
		if it == nil {
			st.session.resetStream(st.streamID, netbase.ERR_HTTP2_PROTOCOL_ERROR)
			return
		}
		status, valid := base.StringToInt(it.Value())
		if !valid {
			st.session.resetStream(st.streamID, netbase.ERR_HTTP2_PROTOCOL_ERROR)
			return
		}
		if status/100 == 1 && status != 101 {
			if status == 103 {
				st.onEarlyHintsReceived(responseHeaders)
			}
			return
		}
		st.responseState = readyForDataOrTrailers
		if st.ioState == stateIdle {
			st.session.resetStream(st.streamID, netbase.ERR_HTTP2_PROTOCOL_ERROR)
			return
		}
		st.saveResponseHeaders(responseHeaders)
	case readyForDataOrTrailers:
		st.responseState = trailersReceived
		st.delegate.OnTrailers(responseHeaders)
	case trailersReceived:
		st.session.resetStream(st.streamID, netbase.ERR_HTTP2_PROTOCOL_ERROR)
	}
}

// A nil buffer is the end-of-stream notification.
func (st *spdyStream) onDataReceived(buffer *spdy.Buffer) {
	// The stream owns the buffer until it passes it to the proxy delegate.
	defer func() {
		if buffer != nil {
			buffer.Discard()
		}
	}()

	if st.responseState == readyForHeaders {
		st.session.resetStream(st.streamID, netbase.ERR_HTTP2_PROTOCOL_ERROR)
		return
	}
	if st.responseState == trailersReceived && buffer != nil {
		st.session.resetStream(st.streamID, netbase.ERR_HTTP2_PROTOCOL_ERROR)
		return
	}
	if st.ioState == stateHalfClosedRemote {
		st.session.resetStream(st.streamID, netbase.ERR_HTTP2_STREAM_CLOSED)
		return
	}
	if buffer == nil {
		if st.ioState == stateOpen {
			st.ioState = stateHalfClosedRemote
			st.delegate.OnDataReceived(nil)
		} else if st.ioState == stateHalfClosedLocal {
			st.ioState = stateClosed
			st.session.closeActiveStream(st.streamID, nil)
		}
		return
	}
	length := buffer.GetRemainingSize()
	st.decreaseRecvWindowSize(length)
	if st.isClosed() {
		return
	}
	buffer.AddConsumeCallback(st.onReadBufferConsumed)
	owned := buffer
	buffer = nil
	st.delegate.OnDataReceived(owned)
}

func (st *spdyStream) onPaddingConsumed(length int) {
	st.decreaseRecvWindowSize(length)
	if st.isClosed() {
		return
	}
	st.increaseRecvWindowSize(length)
}

func (st *spdyStream) onFrameWriteComplete(frameType decoder.FrameType, frameSize int) {
	if frameType != decoder.Headers && frameType != decoder.Data {
		return
	}
	var result netbase.NetError
	if frameType == decoder.Headers {
		result = st.onHeadersSent()
	} else {
		result = st.onDataSent(frameSize)
	}
	if result == netbase.ERR_IO_PENDING {
		return
	}

	if st.pendingSendStatus == noMoreDataToSend {
		if st.ioState == stateOpen {
			st.ioState = stateHalfClosedLocal
		} else if st.ioState == stateHalfClosedRemote {
			st.ioState = stateClosed
		}
	}
	if frameType == decoder.Headers {
		st.delegate.OnHeadersSent()
	} else {
		st.delegate.OnDataSent()
	}
	if st.ioState == stateClosed {
		st.session.closeActiveStream(st.streamID, nil)
	}
}

func (st *spdyStream) onHeadersSent() netbase.NetError {
	st.ioState = stateOpen
	return netbase.OK
}

func (st *spdyStream) onDataSent(frameSize int) netbase.NetError {
	framePayloadSize := frameSize - wire.DataFrameMinimumSize
	st.pendingSendData.DidConsume(framePayloadSize)
	if st.pendingSendData.BytesRemaining() > 0 {
		st.queueNextDataFrame()
		return netbase.ERR_IO_PENDING
	}
	st.pendingSendData = nil
	return netbase.OK
}

func (st *spdyStream) onClose(status error) {
	st.ioState = stateClosed
	if status == netbase.ERR_HTTP2_RST_STREAM_NO_ERROR_RECEIVED {
		if st.responseState == readyForHeaders {
			status = netbase.ERR_HTTP2_PROTOCOL_ERROR
		} else {
			status = nil
		}
	}
	st.closeErr = status
	delegate := st.delegate
	st.delegate = nil
	if delegate != nil {
		delegate.OnClose(status)
	}
	// The delegate can still look up the stream ID during OnClose.
	st.streamID = 0
	st.requestHeaders = nil
	st.responseHeaders = nil
	st.pendingSendData = nil
}

func (st *spdyStream) Cancel(err error) {
	if st.isClosed() {
		return
	}
	if st.streamID != 0 {
		st.session.resetStream(st.streamID, err)
	} else {
		st.session.closeCreatedStream(st, err)
	}
}

func (st *spdyStream) closedError() error {
	if st.closeErr != nil {
		return st.closeErr
	}
	return netbase.ERR_CONNECTION_CLOSED
}

func (st *spdyStream) SendRequestHeaders(requestHeaders *common.HttpHeaderBlock, sendStatus spdySendStatus) error {
	if st.isClosed() {
		return st.closedError()
	}
	base.Check(st.pendingSendStatus == moreDataToSend, "duplicate SpdyStream request headers")
	base.Check(st.requestHeaders == nil, "duplicate SpdyStream request headers")
	base.Check(st.pendingSendData == nil, "duplicate SpdyStream request headers")
	base.Check(st.ioState == stateIdle, "duplicate SpdyStream request headers")
	st.requestHeaders = requestHeaders
	st.pendingSendStatus = sendStatus
	st.session.enqueueStreamWrite(st, decoder.Headers, &headersBufferProducer{stream: st})
	return netbase.ERR_IO_PENDING
}

func (st *spdyStream) SendData(data []byte, sendStatus spdySendStatus) {
	base.Check(st.pendingSendStatus == moreDataToSend, "SpdyStream is not writable")
	base.Check(st.ioState == stateOpen || st.ioState == stateHalfClosedRemote, "SpdyStream is not writable")
	base.Check(st.pendingSendData == nil, "overlapping SpdyStream DATA writes")
	pending := netbase.NewDrainableIOBuffer(data)
	st.pendingSendData = &pending
	st.pendingSendStatus = sendStatus
	st.queueNextDataFrame()
}

// A stream-level WINDOW_UPDATE may resume this write before the session
// revisits its ID. Only streams still waiting for credit need requeueing.
func (st *spdyStream) possiblyResumeIfSendStalled() shouldRequeueStream {
	if st.IsLocallyClosed() || !st.sendStalledByFlowControl {
		return doNotRequeue
	}
	if st.session.isSendStalled() || st.sendWindowSize <= 0 {
		return requeue
	}
	st.sendStalledByFlowControl = false
	st.queueNextDataFrame()
	return doNotRequeue
}

func (st *spdyStream) isClosed() bool { return st.ioState == stateClosed }

func (st *spdyStream) IsLocallyClosed() bool {
	return st.ioState == stateHalfClosedLocal || st.ioState == stateClosed
}

func (st *spdyStream) isRemoteClosed() bool { return st.ioState == stateHalfClosedRemote }
func (st *spdyStream) IsOpen() bool         { return st.ioState == stateOpen }

func (st *spdyStream) queueNextDataFrame() {
	base.Check(st.ioState == stateOpen || st.ioState == stateHalfClosedRemote, "no active SpdyStream DATA write")
	base.Check(st.streamID > 0, "no active SpdyStream DATA write")
	base.Check(st.pendingSendData != nil, "no active SpdyStream DATA write")
	// BytesRemaining is a slice length. Only the final frame may be empty.
	if st.pendingSendStatus != noMoreDataToSend {
		base.Check(st.pendingSendData.BytesRemaining() > 0, "empty SpdyStream DATA without FIN")
	}

	var flags byte
	if st.pendingSendStatus == noMoreDataToSend {
		flags = decoder.FlagEndStream
	}
	dataBuffer := st.session.createDataBuffer(st.streamID, st.pendingSendData.Data(), flags)
	if dataBuffer == nil {
		// PossiblyResumeIfSendStalled retries when window credit arrives.
		return
	}
	payloadSize := dataBuffer.GetRemainingSize() - wire.DataFrameMinimumSize
	if payloadSize != 0 {
		st.decreaseSendWindowSize(payloadSize)
		dataBuffer.AddConsumeCallback(func(consumeSize int, consumeSource spdy.ConsumeSource) {
			st.onWriteBufferConsumed(payloadSize, consumeSize, consumeSource)
		})
	}
	st.session.enqueueStreamWrite(st, decoder.Data, spdy.NewSimpleBufferProducer(dataBuffer))
}

func (st *spdyStream) onEarlyHintsReceived(responseHeaders *common.HttpHeaderBlock) {
	if responseHeaders.Contains("transfer-encoding") {
		st.session.resetStream(st.streamID, netbase.ERR_HTTP2_PROTOCOL_ERROR)
		return
	}
	// Only SPDY_REQUEST_RESPONSE_STREAM can accept early hints. Proxy
	// CONNECTs and preambles are both SPDY_BIDIRECTIONAL_STREAM.
	st.session.resetStream(st.streamID, netbase.ERR_HTTP2_PROTOCOL_ERROR)
}

func (st *spdyStream) saveResponseHeaders(responseHeaders *common.HttpHeaderBlock) {
	if responseHeaders.Contains("transfer-encoding") {
		st.session.resetStream(st.streamID, netbase.ERR_HTTP2_PROTOCOL_ERROR)
		return
	}
	st.responseHeaders = responseHeaders.Clone()
	if st.delegate == nil {
		return
	}
	st.delegate.OnHeadersReceived(st.responseHeaders)
}
