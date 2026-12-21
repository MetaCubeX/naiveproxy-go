// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_stream.cc in NaiveProxy v154.0.8037.49-5.

package http3

import (
	"errors"
	"io"
	"net"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	qh "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/http"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
)

// A handle may detach while the stream continues to process QPACK.
type Stream struct {
	streamHandle
	session *Session
	raw     *core.Stream
	h3      *qh.SpdyStream

	initialHeadersArrived bool
	headersDelivered      bool
	readEOF               bool
	streamClosed          bool
	initialHeaders        *common.HttpHeaderBlock
	trailers              *common.HttpHeaderBlock
	earlyHints            []*common.HttpHeaderBlock
}

// QuicChromiumClientStream::Handle. Keep the handle in the same allocation
// as its stream, but clear the live reference at Handle::OnError. Only the
// fields queried by the proxy client survive detachment.
type streamHandle struct {
	stream              *Stream
	transport           *core.Stream
	readHeadersCallback func(*common.HttpHeaderBlock, error)
	readBodyCallback    func(int, error)
	readBodyBuffer      []byte
	writeCallback       func(error)
	doneReading         bool
	cleanFin            bool
	err                 error
}

func (h *streamHandle) IsOpen() bool { return h.stream != nil }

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

func (h *streamHandle) onCanWrite() {
	if h.writeCallback == nil {
		return
	}
	callback := h.writeCallback
	h.writeCallback = nil
	callback(nil)
}

func (h *streamHandle) onClose() {
	if h.err == nil {
		if h.stream.raw.HasCleanFin() {
			h.err = base.ERR_CONNECTION_CLOSED
		} else if err := h.stream.session.err; errors.Is(err, base.ERR_QUIC_PROTOCOL_ERROR) {
			// Preserve the transport error for errors.As.
			h.err = err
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
	if err := h.stream.session.err; err != nil {
		return nil, err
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
	if st.raw.ReadState().Reset {
		return 0, io.EOF
	}
	if st.session.err != nil {
		return 0, st.session.err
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
	if err := h.stream.session.err; err != nil {
		return err
	}
	defer h.stream.session.finishCallbacks()
	rv := h.stream.writeHeaders(headers, fin)
	if rv != nil {
		rv = protocolError(rv)
		h.reset(rv, qh.StreamCancelled)
	}
	return h.handleIOComplete(rv)
}

func (h *streamHandle) WriteStreamData(data []byte, fin bool, callback func(error)) error {
	if h.stream == nil {
		return h.err
	}
	if err := h.stream.session.err; err != nil {
		return err
	}
	if h.stream.raw.FinBuffered() {
		return net.ErrClosed
	}
	if len(data) == 0 && !fin {
		return nil
	}
	complete, err := h.stream.writeStreamData(data, fin)
	if err != nil {
		return protocolError(err)
	}
	if complete {
		return h.handleIOComplete(nil)
	}
	h.writeCallback = callback
	return base.ERR_IO_PENDING
}

func (h *streamHandle) SetPriority(priority core.HttpStreamPriority) error {
	if h.stream != nil {
		defer h.stream.session.finishCallbacks()
		if err := h.stream.raw.SetPriority(priority, h.stream.h3.MaybeSendPriorityUpdateFrame); err != nil {
			err = protocolError(err)
			h.reset(err, qh.StreamCancelled)
			return err
		}
	}
	return nil
}

func (h *streamHandle) reset(err error, code uint64) {
	if st := h.stream; st != nil {
		st.h3.ResetWithError(code)
		st.onError(err)
		st.onClose()
	}
}

func (h *streamHandle) ID() uint64 { return h.transport.ID() }

func (h *streamHandle) HasBytesToRead() bool {
	if h.stream == nil {
		return false
	}
	return h.stream.h3.HasBytesToRead()
}

func (h *streamHandle) isDoneReading() bool {
	if h.stream == nil {
		return h.doneReading
	}
	return h.stream.h3.IsDoneReading()
}

func (h *streamHandle) saveState() {
	h.cleanFin = h.stream.raw.HasCleanFin()
	h.doneReading = h.stream.h3.IsDoneReading()
}

// An error raised during a synchronous write can detach the handle.
// A clean close after both FINs still preserves the accepted write.
func (h *streamHandle) handleIOComplete(rv error) error {
	if rv != nil || h.stream != nil {
		return rv
	}
	if h.cleanFin {
		return rv
	}
	return h.err
}

func newStream(s *Session, raw *core.Stream) *Stream {
	st := &Stream{session: s, raw: raw}
	st.h3 = qh.NewSpdyStream(s.h3, raw.ID(), raw, st)
	raw.AttachProxyHandle(st.onTransportDataAvailable, st.onCanWrite)
	return st
}

func (st *Stream) OnInitialHeadersComplete(headerList qpack.QuicHeaderList, frameLen uint64) {
	// The base method returns void. Even if it reset the stream, Chromium
	// continues to check the header block and parse the status code.
	st.h3.OnInitialHeadersComplete(headerList, frameLen)
	var headerBlock common.HttpHeaderBlock
	length := int64(-1)
	if !qh.CopyAndValidateHeaders(headerList, &length, &headerBlock) {
		st.h3.ConsumeHeaderList()
		st.h3.OnInvalidHeaders()
		return
	}
	responseCode, ok := qh.ParseHeaderStatusCode(&headerBlock)
	if !ok {
		st.h3.OnInvalidHeaders()
		return
	}
	if responseCode == 101 {
		st.h3.OnInvalidHeaders()
		return
	}
	if responseCode >= 100 && responseCode < 200 {
		st.h3.SetHeadersDecompressed(false)
		st.h3.ConsumeHeaderList()
		if responseCode == 103 {
			st.earlyHints = append(st.earlyHints, &headerBlock)
			if st.IsOpen() && st.h3.ResetCode == 0 {
				st.onEarlyHintsAvailable()
			}
		}
		return
	}
	st.h3.ConsumeHeaderList()
	st.initialHeadersArrived = true
	st.initialHeaders = &headerBlock
	if st.IsOpen() && st.h3.ResetCode == 0 {
		st.notifyHandleOfInitialHeadersAvailableLater()
	}
}

func (st *Stream) OnTrailingHeadersComplete(trailers *common.HttpHeaderBlock, _ uint64) {
	st.trailers = trailers
	if st.IsOpen() && st.h3.ResetCode == 0 {
		st.notifyHandleOfTrailingHeadersAvailableLater()
	}
}

func (st *Stream) OnBodyAvailable() {
	if !st.h3.FinishedReadingHeaders() || !st.headersDelivered {
		return
	}
	if !st.h3.HasBytesToRead() && (st.raw == nil || !st.h3.FinishedReadingTrailers(st.raw.ReadState().FinReceived)) {
		return
	}
	if st.IsOpen() && st.h3.ResetCode == 0 {
		st.notifyHandleOfDataAvailableLater()
	}
}

// QuicChromiumClientStream::OnClose. A normal FIN
// leaves the proxy handle attached because it never calls OnFinRead.
// A reset closing both halves or a session shutdown ends the stream.
func (st *Stream) onClose() {
	if st.IsOpen() {
		st.streamHandle.onClose()
	}
	st.streamClosed = true
	st.h3.CloseReadSide()
	st.h3.OnClose()
	delete(st.session.active, st.ID())
	st.earlyHints = nil
	st.initialHeaders = nil
	st.trailers = nil
}

// QuicStream::OnCanWrite has already flushed data and checked that the
// stream buffer is empty before handing control back to this callback.
func (st *Stream) onCanWrite() {
	if st.IsOpen() {
		st.streamHandle.onCanWrite()
	}
}

func (st *Stream) writeHeaders(headers *common.HttpHeaderBlock, fin bool) error {
	if !st.session.conn.OneRTTKeysAvailable() {
		chromium.Check(headers.Contains(":method"), "missing :method in 0-RTT request")
	}
	_, err := st.h3.WriteHeaders(st.raw, headers, fin)
	return err
}

func (st *Stream) writeStreamData(data []byte, fin bool) (bool, error) {
	if _, err := st.h3.WriteOrBufferBody(st.raw, data, fin); err != nil {
		return false, err
	}
	return !st.raw.HasBufferedData(), nil
}

func (st *Stream) createHandle() *streamHandle {
	chromium.Check(st.stream == nil, "QUIC stream already has a handle")
	st.streamHandle = streamHandle{stream: st, transport: st.raw}
	st.saveState()
	if st.initialHeadersArrived {
		st.onInitialHeadersAvailable()
	}
	return &st.streamHandle
}

func (st *Stream) onError(err error) {
	if st.IsOpen() {
		st.streamHandle.onError(err)
	}
}

func (st *Stream) read(buffer []byte) (int, error) {
	if st.h3.IsDoneReading() {
		return 0, io.EOF
	}
	// If a reset has arrived, the sequencer has already discarded its queue.
	// The transport callback releases borrowed views before publishing EOF.
	if !st.h3.HasBytesToRead() || st.raw.ReadState().Reset {
		return 0, base.ERR_IO_PENDING
	}
	n := st.h3.Readv(buffer)
	// MarkConsumed can close the sequencer during Readv.
	if !st.h3.HasBytesToRead() && st.raw.ReadState().FinReceived && !st.readEOF {
		st.processRead()
	}
	return n, nil
}

func (st *Stream) notifyHandleOfInitialHeadersAvailableLater() {
	st.session.runner.PostTask(st.notifyHandleOfInitialHeadersAvailable)
}

func (st *Stream) notifyHandleOfInitialHeadersAvailable() {
	if !st.IsOpen() {
		return
	}
	if !st.headersDelivered {
		st.onInitialHeadersAvailable()
	}
}

func (st *Stream) notifyHandleOfTrailingHeadersAvailableLater() {
	st.session.runner.PostTask(st.notifyHandleOfTrailingHeadersAvailable)
}

func (st *Stream) notifyHandleOfTrailingHeadersAvailable() {
	if !st.IsOpen() {
		return
	}
	if !st.h3.TrailersDecompressed() {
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
	if st.IsOpen() {
		st.onDataAvailable()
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

func (st *Stream) processRead() {
	if st.raw.ReadState().Reset {
		// A reset interrupts even a decoder blocked on QPACK.
		_, err := st.raw.PeekRegion(st.h3.SequencerOffset())
		st.handleReadResult(err)
		return
	}
	st.handleReadResult(st.h3.OnDataAvailable())
}

// QuicSpdyStream::CloseReadSide follows the base stream. A later
// STOP_SENDING can complete OnClose without a new QPACK cancellation.
func (st *Stream) onReadSideClosed() {
	st.h3.CloseReadSide()
	st.readEOF = true
	if st.raw.FinBuffered() || st.raw.WriteSideClosed() {
		st.onClose()
	}
}

func (st *Stream) handleReadResult(err error) {
	if st.streamClosed || st.session.err != nil || st.session.h3.Err != nil {
		return
	}
	if st.h3.ResetCode != 0 {
		st.onClose()
		return
	}
	if err == io.EOF {
		st.readEOF = true
	} else if err != nil {
		var reset *core.StreamError
		if !errors.As(err, &reset) || !reset.Remote {
			st.reset(protocolError(err), qh.StreamCancelled)
			return
		}
		st.onReadSideClosed()
	}
}
