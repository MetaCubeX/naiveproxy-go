// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_stream.cc in NaiveProxy v154.0.8037.49-5.

package quic

import (
	"io"
	"net"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
)

// Only outgoing streams have a max_stream_limit_pending_delay. An immediate
// grant has zero delay, so use a negative value for std::nullopt.
const noStreamLimitPendingDelay time.Duration = -1

// ScopedBoolSaver prevents a synchronous stream operation from invoking
// its owner's completion callback on the same stack.
func scopedBoolSaver(v *bool, newValue bool) func() {
	old := *v
	*v = newValue
	return func() { *v = old }
}

type earlyHints struct {
	headers  common.HttpHeaderBlock
	frameLen uint64
}

// A handle may detach while the stream continues to process QPACK.
type Stream struct {
	*core.SpdyStream
	handle                     *streamHandle
	session                    *Session
	initialHeadersArrived      bool
	headersDelivered           bool
	initialHeaders             common.HttpHeaderBlock
	initialHeadersFrameLen     uint64
	earlyHints                 chromium.CircularDeque[earlyHints]
	maxStreamLimitPendingDelay time.Duration
}

// QuicChromiumClientStream::Handle can outlive the stream. SaveState keeps
// the fields queried by the proxy once OnError clears the live pointer.
type streamHandle struct {
	stream                     *Stream
	mayInvokeCallbacks         bool
	readHeadersCallback        func(int, error)
	readHeadersBuffer          *common.HttpHeaderBlock
	readBodyCallback           func(int, error)
	readBodyBuffer             []byte
	writeCallback              func(int, error)
	id                         uint32
	connectionError            core.QuicErrorCode
	streamError                core.RstStreamErrorCode
	finSent, finReceived       bool
	doneReading                bool
	err                        error
	maxStreamLimitPendingDelay time.Duration
}

func newStreamHandle(stream *Stream, maxStreamLimitPendingDelay time.Duration) *streamHandle {
	h := &streamHandle{
		stream:                     stream,
		mayInvokeCallbacks:         true,
		maxStreamLimitPendingDelay: maxStreamLimitPendingDelay,
	}
	h.saveState()
	return h
}

// Handle::~Handle invalidates callbacks and releases the handle. The
// owner decides whether to reset the stream before dropping its reference.
func (h *streamHandle) Close() {
	h.readHeadersCallback, h.readHeadersBuffer = nil, nil
	h.CancelReadBody()
	h.writeCallback = nil
	if h.stream != nil {
		h.stream.clearHandle()
		h.saveState()
		h.stream = nil
		h.err = net.ErrClosed
	}
}

func (h *streamHandle) IsOpen() bool { return h != nil && h.stream != nil }

func (h *streamHandle) onEarlyHintsAvailable() {
	if h.readHeadersCallback == nil {
		return
	}
	n, rv := h.stream.deliverEarlyHints(h.readHeadersBuffer)
	h.readHeadersBuffer = nil
	h.resetAndRun(&h.readHeadersCallback, n, rv)
}

func (h *streamHandle) onInitialHeadersAvailable() {
	if h.readHeadersCallback == nil {
		return
	}
	n, rv := h.stream.deliverInitialHeaders(h.readHeadersBuffer)
	h.readHeadersBuffer = nil
	h.resetAndRun(&h.readHeadersCallback, n, rv)
}

func (h *streamHandle) onDataAvailable() {
	if h.readBodyCallback == nil {
		return
	}
	n, rv := h.stream.read(h.readBodyBuffer)
	if rv == base.ERR_IO_PENDING {
		return
	}
	h.readBodyBuffer = nil
	h.resetAndRun(&h.readBodyCallback, n, rv)
}

func (h *streamHandle) OnCanWrite() {
	if h.writeCallback == nil {
		return
	}
	h.resetAndRun(&h.writeCallback, 0, nil)
}

func (h *streamHandle) onClose() {
	if h.err == nil {
		if h.stream.StreamError() == core.StreamNoError && h.stream.ConnectionError() == core.NoError &&
			h.stream.FinSent() && h.stream.FinReceived() {
			h.err = base.ERR_CONNECTION_CLOSED
		} else if err := h.stream.session.SpdySession.Err(); err != nil {
			// Preserve the transport error for errors.As.
			h.err = protocolError(err)
		} else {
			h.err = base.ERR_QUIC_PROTOCOL_ERROR
		}
	}
	h.onError(h.err)
}

func (h *streamHandle) onError(err error) {
	h.err = err
	runner := h.stream.session.runner
	h.saveState()
	h.stream = nil
	// A packet flusher can close the stream on its caller's stack.
	runner.PostTask(func() { h.invokeCallbacksOnClose(err) })
}

func (h *streamHandle) invokeCallbacksOnClose(err error) {
	h.readBodyBuffer = nil
	h.readHeadersBuffer = nil
	// Close clears the remaining callbacks if the owner disconnects.
	for _, callback := range [...]*func(int, error){&h.readHeadersCallback, &h.readBodyCallback, &h.writeCallback} {
		if *callback != nil {
			h.resetAndRun(callback, 0, err)
		}
	}
}

func (h *streamHandle) ReadInitialHeaders(headerBlock *common.HttpHeaderBlock, callback func(int, error)) (int, error) {
	defer scopedBoolSaver(&h.mayInvokeCallbacks, false)()
	if h.stream == nil {
		return 0, h.err
	}
	n, rv := h.stream.deliverEarlyHints(headerBlock)
	if rv != base.ERR_IO_PENDING {
		return n, rv
	}
	n, rv = h.stream.deliverInitialHeaders(headerBlock)
	if rv != base.ERR_IO_PENDING {
		return n, rv
	}
	h.readHeadersBuffer = headerBlock
	h.setCallback(callback, &h.readHeadersCallback)
	return 0, base.ERR_IO_PENDING
}

// The proxy never calls ReadTrailingHeaders. FIN alone does not complete
// a read when trailing headers are still undelivered.
func (h *streamHandle) ReadBody(buffer []byte, callback func(int, error)) (int, error) {
	defer scopedBoolSaver(&h.mayInvokeCallbacks, false)()
	if h.isDoneReading() {
		return 0, io.EOF
	}
	if h.stream == nil {
		return 0, h.err
	}
	st := h.stream
	if st.ReadSideClosed() {
		return 0, io.EOF
	}
	if len(buffer) == 0 {
		return 0, nil
	}

	n, rv := st.read(buffer)
	if rv != base.ERR_IO_PENDING {
		return n, rv
	}
	h.setCallback(callback, &h.readBodyCallback)
	h.readBodyBuffer = buffer
	return 0, base.ERR_IO_PENDING
}

// WriteHeaders returns zero on a detached handle. The proxy reads the
// saved error through ReadInitialHeaders after DoSendRequestComplete.
func (h *streamHandle) WriteHeaders(headers *common.HttpHeaderBlock, fin bool) (int, error) {
	if h.stream == nil {
		return 0, nil
	}
	return h.handleIOComplete(h.stream.writeHeaders(headers, fin), nil)
}

func (h *streamHandle) WriteStreamData(data []byte, fin bool, callback func(int, error)) error {
	defer scopedBoolSaver(&h.mayInvokeCallbacks, false)()
	if h.stream == nil {
		return h.err
	}
	// The Go endpoint can half-close or issue an empty Write.
	if h.stream.FinBuffered() {
		return net.ErrClosed
	}
	if len(data) == 0 && !fin {
		return nil
	}
	if h.stream.writeStreamData(data, fin) {
		_, rv := h.handleIOComplete(0, nil)
		return rv
	}
	h.setCallback(callback, &h.writeCallback)
	return base.ERR_IO_PENDING
}

func (h *streamHandle) SetPriority(priority core.HttpStreamPriority) {
	if h.stream != nil {
		h.stream.SetPriority(priority)
	}
}

func (h *streamHandle) Reset(code core.RstStreamErrorCode) {
	if h.stream != nil {
		h.stream.Reset(code)
	}
}

func (h *streamHandle) ID() uint32 {
	if h.stream == nil {
		return h.id
	}
	return h.stream.ID()
}

func (h *streamHandle) HasBytesToRead() bool {
	if h.stream == nil {
		return false
	}
	return h.stream.SpdyStream.HasBytesToRead()
}

func (h *streamHandle) isDoneReading() bool {
	if h.stream == nil {
		return h.doneReading
	}
	return h.stream.IsDoneReading()
}

func (h *streamHandle) saveState() {
	h.finSent = h.stream.FinSent()
	h.finReceived = h.stream.FinReceived()
	h.id = h.stream.ID()
	h.connectionError = h.stream.ConnectionError()
	h.streamError = h.stream.StreamError()
	h.doneReading = h.stream.IsDoneReading()
}

func (h *streamHandle) setCallback(newCallback func(int, error), callback *func(int, error)) {
	chromium.Check(!h.mayInvokeCallbacks, "setting a QUIC stream callback outside an I/O operation")
	*callback = newCallback
}

func (h *streamHandle) resetAndRun(callback *func(int, error), n int, rv error) {
	chromium.Check(h.mayInvokeCallbacks, "reentrant QUIC stream callback")
	run := *callback
	*callback = nil
	run(n, rv)
}

// An error raised during a synchronous write can detach the handle.
// A clean close after both FINs still preserves the accepted write.
func (h *streamHandle) handleIOComplete(n int, rv error) (int, error) {
	if rv != nil || h.stream != nil {
		return n, rv
	}
	if h.streamError == core.StreamNoError && h.connectionError == core.NoError && h.finSent && h.finReceived {
		return n, rv
	}
	return 0, h.err
}

func newStream(id uint32, s *Session, maxStreamLimitPendingDelay time.Duration) *Stream {
	st := &Stream{session: s, maxStreamLimitPendingDelay: maxStreamLimitPendingDelay}
	st.SpdyStream = core.NewSpdyStream(id, s.SpdySession)
	st.SetClientStream(st)
	return st
}

func (st *Stream) OnInitialHeadersComplete(frameLen uint64, headerList qpack.QuicHeaderList) {
	// The base method returns void. Even if it reset the stream, Chromium
	// continues to check the header block and parse the status code.
	st.SpdyStream.OnInitialHeadersComplete(frameLen, headerList)
	var headerBlock common.HttpHeaderBlock
	length := int64(-1)
	if !core.CopyAndValidateHeaders(headerList, &length, &headerBlock) {
		st.ConsumeHeaderList()
		st.OnInvalidHeaders()
		return
	}
	responseCode, ok := core.ParseHeaderStatusCode(&headerBlock)
	if !ok {
		st.OnInvalidHeaders()
		return
	}
	if responseCode == 101 {
		st.OnInvalidHeaders()
		return
	}
	if responseCode >= 100 && responseCode < 200 {
		st.SetHeadersDecompressed(false)
		st.ConsumeHeaderList()
		if responseCode == 103 {
			st.earlyHints.PushBack(earlyHints{headerBlock, frameLen})
			if st.handle != nil {
				st.handle.onEarlyHintsAvailable()
			}
		}
		return
	}
	st.ConsumeHeaderList()
	st.initialHeadersArrived = true
	st.initialHeaders = headerBlock
	st.initialHeadersFrameLen = frameLen
	if st.handle != nil {
		st.notifyHandleOfInitialHeadersAvailableLater()
	}
}

func (st *Stream) OnTrailingHeadersComplete(frameLen uint64, headerList qpack.QuicHeaderList) {
	st.SpdyStream.OnTrailingHeadersComplete(frameLen, headerList)
	if st.handle != nil {
		st.notifyHandleOfTrailingHeadersAvailableLater()
	}
}

func (st *Stream) OnBodyAvailable() {
	if !st.FinishedReadingHeaders() || !st.headersDelivered {
		return
	}
	if !st.SpdyStream.HasBytesToRead() && !st.FinishedReadingTrailers() {
		return
	}
	if st.handle != nil {
		st.notifyHandleOfDataAvailableLater()
	}
}

// QuicChromiumClientStream::OnClose. A normal FIN
// leaves the proxy handle attached because it never calls OnFinRead.
// A reset closing both halves or a session shutdown ends the stream.
func (st *Stream) OnClose() {
	if st.handle != nil {
		st.handle.onClose()
		st.handle = nil
	}
	st.Stream.OnClose()
	st.earlyHints.Clear()
	st.initialHeaders.Clear()
}

func (st *Stream) OnCanWrite() {
	st.Stream.OnCanWrite()
	if !st.HasBufferedData() && st.handle != nil {
		st.handle.OnCanWrite()
	}
}

func (st *Stream) writeHeaders(headers *common.HttpHeaderBlock, fin bool) int {
	if !st.session.OneRTTKeysAvailable() {
		chromium.Check(headers.Contains(":method"), "missing :method in 0-RTT request")
	}
	return st.SpdyStream.WriteHeaders(headers, fin)
}

func (st *Stream) writeStreamData(data []byte, fin bool) bool {
	st.WriteOrBufferBody(data, fin)
	return !st.HasBufferedData()
}

func (st *Stream) createHandle() *streamHandle {
	chromium.Check(st.handle == nil, "QUIC stream already has a handle")
	chromium.Check(st.maxStreamLimitPendingDelay != noStreamLimitPendingDelay, "cannot create a handle for an incoming stream")
	handle := newStreamHandle(st, st.maxStreamLimitPendingDelay)
	st.handle = handle
	if st.initialHeadersArrived {
		st.handle.onInitialHeadersAvailable()
	}
	return handle
}

func (st *Stream) clearHandle() {
	st.handle = nil
}

func (st *Stream) OnError(err error) {
	if st.handle != nil {
		handle := st.handle
		st.handle = nil
		handle.onError(err)
	}
}

func (st *Stream) read(buffer []byte) (int, error) {
	if st.IsDoneReading() {
		return 0, io.EOF
	}
	if !st.SpdyStream.HasBytesToRead() {
		return 0, base.ERR_IO_PENDING
	}
	return st.Readv(buffer), nil
}

func (st *Stream) notifyHandleOfInitialHeadersAvailableLater() {
	st.session.runner.PostTask(st.notifyHandleOfInitialHeadersAvailable)
}

func (st *Stream) notifyHandleOfInitialHeadersAvailable() {
	if st.handle == nil {
		return
	}
	if !st.headersDelivered {
		st.handle.onInitialHeadersAvailable()
	}
}

func (st *Stream) notifyHandleOfTrailingHeadersAvailableLater() {
	st.session.runner.PostTask(st.notifyHandleOfTrailingHeadersAvailable)
}

func (st *Stream) notifyHandleOfTrailingHeadersAvailable() {
	if st.handle == nil {
		return
	}
	if !st.TrailersDecompressed() {
		return
	}
	if !st.headersDelivered {
		return
	}
	st.notifyHandleOfDataAvailableLater()
	// QuicProxyClientSocket never calls ReadTrailingHeaders. There is
	// no header callback to run and the trailers remain unconsumed.
}

func (st *Stream) deliverEarlyHints(headers *common.HttpHeaderBlock) (int, error) {
	if st.earlyHints.Empty() {
		return 0, base.ERR_IO_PENDING
	}
	hints := st.earlyHints.Front()
	*headers = hints.headers
	frameLen := hints.frameLen
	st.earlyHints.PopFront()
	return int(frameLen), nil
}

func (st *Stream) deliverInitialHeaders(headers *common.HttpHeaderBlock) (int, error) {
	if !st.initialHeadersArrived {
		return 0, base.ERR_IO_PENDING
	}
	st.headersDelivered = true
	if st.initialHeaders.Len() == 0 {
		return 0, base.ERR_INVALID_RESPONSE
	}
	st.OnBodyAvailable()
	*headers = st.initialHeaders
	st.initialHeaders.Clear()
	return int(st.initialHeadersFrameLen), nil
}

func (st *Stream) notifyHandleOfDataAvailableLater() {
	st.session.runner.PostTask(st.notifyHandleOfDataAvailable)
}

func (st *Stream) notifyHandleOfDataAvailable() {
	if st.handle != nil {
		st.handle.onDataAvailable()
	}
}
