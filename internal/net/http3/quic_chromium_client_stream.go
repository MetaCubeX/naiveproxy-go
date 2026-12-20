// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_stream.cc in NaiveProxy v154.0.8037.49-5.

package http3

import (
	"errors"
	"io"
	"os"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	qh "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/http"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
)

// The stream and proxy socket share an allocation. The socket owns
// the handle, which can detach while the stream still processes QPACK.
type Stream struct {
	quicProxyClientSocket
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
	readReset             <-chan struct{}
}

// QuicChromiumClientStream::Handle. Keep the handle in the same allocation
// as its stream, but clear the live reference at Handle::OnError. Only the
// fields queried by the proxy client survive detachment.
type streamHandle struct {
	stream             *Stream
	onQueued           func()
	response           *common.HttpHeaderBlock
	responseErr        error
	responseReady      chan struct{}
	readHeadersPending bool
	doneReading        bool
	cleanFin           bool
	err                error
}

var _ spdy.QUICClientStream = (*quicProxyClientSocket)(nil)

func (h *streamHandle) isOpen() bool { return h.stream != nil }

func (h *streamHandle) onEarlyHintsAvailable() {
	if !h.readHeadersPending {
		return
	}
	h.completeReadHeaders(h.stream.deliverEarlyHints())
}

func (h *streamHandle) onInitialHeadersAvailable() {
	if !h.readHeadersPending {
		return
	}
	h.completeReadHeaders(h.stream.deliverInitialHeaders())
}

// Only the waiting Go reader owns the destination buffer. It resumes
// this callback under Session.mu and can see a spurious notification.
func (h *streamHandle) onDataAvailable(buffer []byte) (int, error) {
	st := h.stream
	n, rv := st.read(buffer)
	if rv == base.ERR_IO_PENDING {
		return 0, rv
	}
	return st.onReadComplete(n, rv)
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
	st := h.stream
	h.saveState()
	h.stream = nil
	h.onQueued = nil
	st.postTask((*Stream).invokeCallbacksOnClose)
}

func (st *Stream) invokeCallbacksOnClose() {
	if st.readHeadersPending {
		st.completeReadHeaders(nil, st.err)
	}
	// Wake body readers next. The transport wakes a blocked writer on
	// DetachHandle, Reset or connection close.
	st.notify()
}

func (h *streamHandle) readInitialHeaders() (*common.HttpHeaderBlock, error) {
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
	h.readHeadersPending = true
	return nil, base.ERR_IO_PENDING
}

// The proxy never calls ReadTrailingHeaders. FIN alone does not complete
// a read when trailing headers are still undelivered.
func (h *streamHandle) readBody(buffer []byte) (int, error) {
	if h.isDoneReading() {
		return 0, io.EOF
	}
	if h.stream == nil {
		return 0, h.err
	}
	st := h.stream
	if st.readSideReset() {
		// The transport can publish a reset before the decoder callback
		// acquires Session.mu. Release borrowed DATA before reporting EOF.
		if !st.readEOF {
			st.processRead()
		}
		return 0, io.EOF
	}
	if st.session.err != nil {
		return 0, st.session.err
	}
	if st.readDeadlineExpired() {
		return 0, os.ErrDeadlineExceeded
	}
	if len(buffer) == 0 {
		return 0, nil
	}
	return st.read(buffer)
}

// WriteHeaders returns zero on a detached handle. The proxy reads the
// saved error through ReadInitialHeaders after DoSendRequestComplete.
func (h *streamHandle) writeHeaders(headers *common.HttpHeaderBlock, fin bool) error {
	if h.stream == nil {
		return nil
	}
	if err := h.stream.session.err; err != nil {
		return err
	}
	rv := h.stream.writeHeaders(headers, fin)
	if rv != nil {
		rv = protocolError(rv)
		h.reset(rv, qh.StreamCancelled)
	}
	return h.handleIOComplete(rv)
}

func (h *streamHandle) writeStreamData(data []byte, fin bool) (int, error) {
	if h.stream == nil {
		return 0, h.err
	}
	if err := h.stream.session.err; err != nil {
		return 0, err
	}
	accepted, complete, err := h.stream.writeStreamData(data, fin)
	if err != nil || complete {
		return accepted, h.handleIOComplete(err)
	}
	return accepted, base.ERR_IO_PENDING
}

func (h *streamHandle) setPriority(priority core.HttpStreamPriority) error {
	if h.stream != nil {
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

func (c *quicProxyClientSocket) ID() uint64 { return c.transport.ID() }

func (h *streamHandle) hasBytesToRead() bool {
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
			if st.isOpen() && st.h3.ResetCode == 0 {
				st.onEarlyHintsAvailable()
			}
		}
		return
	}
	st.h3.ConsumeHeaderList()
	st.initialHeadersArrived = true
	st.initialHeaders = &headerBlock
	if st.isOpen() && st.h3.ResetCode == 0 {
		st.postTask((*Stream).notifyHandleOfInitialHeadersAvailable)
	}
}

func (st *Stream) OnTrailingHeadersComplete(trailers *common.HttpHeaderBlock, _ uint64) {
	st.trailers = trailers
	if st.isOpen() && st.h3.ResetCode == 0 {
		st.postTask((*Stream).notifyHandleOfTrailingHeadersAvailable)
	}
}

func (st *Stream) OnBodyAvailable() {
	if !st.h3.FinishedReadingHeaders() || !st.headersDelivered {
		return
	}
	if !st.h3.HasBytesToRead() && (st.raw == nil || !st.h3.FinishedReadingTrailers(st.raw.ReadState().FinReceived)) {
		return
	}
	if st.isOpen() && st.h3.ResetCode == 0 {
		st.postTask((*Stream).notifyHandleOfDataAvailable)
	}
}

// QuicChromiumClientStream::OnClose. A normal FIN
// leaves the proxy handle attached because it never calls OnFinRead.
// A reset closing both halves or a session shutdown ends the stream.
func (st *Stream) onClose() {
	if st.isOpen() {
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

func (st *Stream) writeHeaders(headers *common.HttpHeaderBlock, fin bool) error {
	// TlsClientHandshaker::one_rtt_keys_available checks HANDSHAKE_COMPLETE.
	select {
	case <-st.session.conn.HandshakeComplete():
	default:
		if !headers.Contains(":method") {
			panic("missing :method in 0-RTT request")
		}
	}
	if _, err := st.h3.WriteHeaders(st.raw, headers, fin); err != nil {
		return err
	}
	st.writeClosed = fin
	return nil
}

func (st *Stream) writeStreamData(data []byte, fin bool) (int, bool, error) {
	accepted, err := st.h3.WriteOrBufferBody(st.raw, data, fin)
	if err != nil {
		return accepted, false, err
	}
	// HasBufferedData also includes any unsubmitted suffix of this Go
	// write. A large DATA frame is admitted in bounded transport spans.
	return accepted, accepted == len(data) && st.raw.TakeWriteCompletion(), nil
}

func (st *Stream) createHandle() *quicProxyClientSocket {
	if st.stream != nil {
		panic("QUIC stream already has a handle")
	}
	st.owner = st.session
	st.transport = st.raw
	st.streamHandle = streamHandle{stream: st, responseReady: make(chan struct{})}
	st.saveState()
	if st.initialHeadersArrived {
		st.onInitialHeadersAvailable()
	}
	st.attachProxyHandle()
	return &st.quicProxyClientSocket
}

func (st *Stream) onError(err error) {
	if st.isOpen() {
		st.streamHandle.onError(err)
	}
}

func (st *Stream) read(buffer []byte) (int, error) {
	if st.h3.IsDoneReading() {
		return 0, io.EOF
	}
	// If a reset has arrived, the sequencer has already discarded its queue.
	// The transport callback releases borrowed views before publishing EOF.
	if !st.h3.HasBytesToRead() || st.readSideReset() {
		return 0, base.ERR_IO_PENDING
	}
	n := st.h3.Readv(buffer)
	// MarkConsumed can close the sequencer while this handle owns the
	// HTTP/3 lock. Deliver the final notification here.
	if !st.h3.HasBytesToRead() && st.raw.ReadState().FinReceived && !st.readEOF {
		st.processRead()
	}
	return n, nil
}

func (st *Stream) notifyHandleOfInitialHeadersAvailable() {
	if !st.isOpen() {
		return
	}
	if !st.headersDelivered {
		st.onInitialHeadersAvailable()
	}
}

func (st *Stream) notifyHandleOfTrailingHeadersAvailable() {
	if !st.isOpen() {
		return
	}
	if !st.h3.TrailersDecompressed() {
		return
	}
	if !st.headersDelivered {
		return
	}
	st.postTask((*Stream).notifyHandleOfDataAvailable)
	// QuicProxyClientSocket never calls ReadTrailingHeaders. There is
	// no header callback to run and the trailers remain unconsumed.
}

func (st *Stream) notifyHandleOfDataAvailable() {
	if st.isOpen() {
		st.notify()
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
	if st.readSideReset() {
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
	if st.writeClosed || st.raw.WriteSideClosed() {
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
