// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_stream.cc in NaiveProxy v154.0.8037.49-5.

package quic

import (
	"io"
	"net"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
)

// A handle may detach while the stream continues to process QPACK.
type Stream struct {
	handle  *streamHandle
	session *Session
	*core.SpdyStream

	initialHeadersArrived bool
	headersDelivered      bool
	initialHeaders        *common.HttpHeaderBlock
	trailers              *common.HttpHeaderBlock
	earlyHints            []*common.HttpHeaderBlock
}

// QuicChromiumClientStream::Handle can outlive the stream. SaveState keeps
// the fields queried by the proxy once OnError clears the live pointer.
type streamHandle struct {
	stream              *Stream
	id                  uint64
	readHeadersCallback func(*common.HttpHeaderBlock, error)
	readBodyCallback    func(int, error)
	readBodyBuffer      []byte
	writeCallback       func(error)
	doneReading         bool
	finSent             bool
	finReceived         bool
	streamError         core.RstStreamErrorCode
	connectionError     core.QuicErrorCode
	err                 error
}

// Handle::~Handle invalidates callbacks and releases the handle. The
// owner decides whether to reset the stream before dropping its reference.
func (h *streamHandle) Close() {
	h.readHeadersCallback = nil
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
	headers, rv := h.stream.deliverEarlyHints()
	callback := h.readHeadersCallback
	h.readHeadersCallback = nil
	callback(headers, rv)
}

func (h *streamHandle) onInitialHeadersAvailable() {
	if h.readHeadersCallback == nil {
		return
	}
	headers, rv := h.stream.deliverInitialHeaders()
	callback := h.readHeadersCallback
	h.readHeadersCallback = nil
	callback(headers, rv)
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
	callback := h.readBodyCallback
	h.readBodyCallback = nil
	callback(n, rv)
}

func (h *streamHandle) OnCanWrite() {
	if h.writeCallback == nil {
		return
	}
	callback := h.writeCallback
	h.writeCallback = nil
	callback(nil)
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
	// Headers, body and write have different Go callback signatures.
	// Disconnect clears the remaining callbacks, like invalidating a WeakPtr.
	if callback := h.readHeadersCallback; callback != nil {
		h.readHeadersCallback = nil
		callback(nil, err)
	}
	if callback := h.readBodyCallback; callback != nil {
		h.readBodyCallback = nil
		callback(0, err)
	}
	if callback := h.writeCallback; callback != nil {
		h.writeCallback = nil
		callback(err)
	}
}

func (h *streamHandle) ReadInitialHeaders(callback func(*common.HttpHeaderBlock, error)) (*common.HttpHeaderBlock, error) {
	if h.stream == nil {
		return nil, h.err
	}
	response, rv := h.stream.deliverEarlyHints()
	if rv != base.ERR_IO_PENDING {
		return response, rv
	}
	response, rv = h.stream.deliverInitialHeaders()
	if rv != base.ERR_IO_PENDING {
		return response, rv
	}
	h.readHeadersCallback = callback
	return nil, base.ERR_IO_PENDING
}

// The proxy never calls ReadTrailingHeaders. FIN alone does not complete
// a read when trailing headers are still undelivered.
func (h *streamHandle) ReadBody(buffer []byte, callback func(int, error)) (int, error) {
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
	h.readBodyCallback = callback
	h.readBodyBuffer = buffer
	return 0, base.ERR_IO_PENDING
}

// WriteHeaders returns zero on a detached handle. The proxy reads the
// saved error through ReadInitialHeaders after DoSendRequestComplete.
func (h *streamHandle) WriteHeaders(headers *common.HttpHeaderBlock, fin bool) error {
	if h.stream == nil {
		return nil
	}
	h.stream.writeHeaders(headers, fin)
	return h.handleIOComplete(nil)
}

func (h *streamHandle) WriteStreamData(data []byte, fin bool, callback func(error)) error {
	if h.stream == nil {
		return h.err
	}
	if h.stream.FinBuffered() {
		return net.ErrClosed
	}
	if len(data) == 0 && !fin {
		return nil
	}
	if h.stream.writeStreamData(data, fin) {
		return h.handleIOComplete(nil)
	}
	h.writeCallback = callback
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

func (h *streamHandle) ID() uint64 {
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

// An error raised during a synchronous write can detach the handle.
// A clean close after both FINs still preserves the accepted write.
func (h *streamHandle) handleIOComplete(rv error) error {
	if rv != nil || h.stream != nil {
		return rv
	}
	if h.streamError == core.StreamNoError && h.connectionError == core.NoError && h.finSent && h.finReceived {
		return rv
	}
	return h.err
}

func newStream(s *Session, raw *core.Stream) *Stream {
	st := &Stream{session: s}
	st.SpdyStream = core.NewSpdyStream(s.SpdySession, raw, st)
	raw.SetClientStream(st)
	return st
}

func (st *Stream) OnInitialHeadersComplete(headerList qpack.QuicHeaderList, frameLen uint64) {
	// The base method returns void. Even if it reset the stream, Chromium
	// continues to check the header block and parse the status code.
	st.SpdyStream.OnInitialHeadersComplete(headerList, frameLen)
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
			st.earlyHints = append(st.earlyHints, &headerBlock)
			if st.handle != nil {
				st.handle.onEarlyHintsAvailable()
			}
		}
		return
	}
	st.ConsumeHeaderList()
	st.initialHeadersArrived = true
	st.initialHeaders = &headerBlock
	if st.handle != nil {
		st.notifyHandleOfInitialHeadersAvailableLater()
	}
}

func (st *Stream) OnTrailingHeadersComplete(trailers *common.HttpHeaderBlock, _ uint64) {
	st.trailers = trailers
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
	st.earlyHints = nil
	st.initialHeaders = nil
	st.trailers = nil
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
	handle := &streamHandle{stream: st}
	handle.saveState()
	st.handle = handle
	if st.initialHeadersArrived {
		st.handle.onInitialHeadersAvailable()
	}
	return handle
}

func (st *Stream) clearHandle() {
	st.handle = nil
}

func (st *Stream) OnCanWrite() {
	st.Stream.OnCanWrite()
	if !st.HasBufferedData() && st.handle != nil {
		st.handle.OnCanWrite()
	}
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

func (st *Stream) notifyHandleOfDataAvailableLater() {
	st.session.runner.PostTask(st.notifyHandleOfDataAvailable)
}

func (st *Stream) notifyHandleOfDataAvailable() {
	if st.handle != nil {
		st.handle.onDataAvailable()
	}
}

// For the proxy a non-negative frame length is success. It does not use
// that byte count, so deliver the header block and the error directly.
func (st *Stream) deliverEarlyHints() (*common.HttpHeaderBlock, error) {
	if len(st.earlyHints) == 0 {
		return nil, base.ERR_IO_PENDING
	}
	hints := st.earlyHints[0]
	st.earlyHints[0] = nil
	st.earlyHints = st.earlyHints[1:]
	return hints, nil
}

func (st *Stream) deliverInitialHeaders() (*common.HttpHeaderBlock, error) {
	if !st.initialHeadersArrived {
		return nil, base.ERR_IO_PENDING
	}
	st.headersDelivered = true
	if st.initialHeaders == nil || st.initialHeaders.Len() == 0 {
		return nil, base.ERR_INVALID_RESPONSE
	}
	// OnBodyAvailable may have run before the header callback was installed.
	st.OnBodyAvailable()
	headers := st.initialHeaders
	st.initialHeaders = nil
	return headers, nil
}
