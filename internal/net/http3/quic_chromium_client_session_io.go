// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5.

package http3

import (
	"context"
	"fmt"
	"net"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
	qh "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/http"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
)

// ClientApplication bridges the QUIC packet loop and HTTP/3. Packet
// callbacks enter with the transport lock released. They may call back
// into the transport but cannot wait for the packet loop to stop.
var _ core.ClientApplication = (*Session)(nil)

func (s *Session) openStaticStream(streamType uint64) qpack.StreamWriter {
	if stream := s.conn.OpenStaticStream(streamType); stream != nil {
		return stream
	}
	return nil
}

func (s *Session) SendInitialData() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.h3.Err != nil {
		return protocolError(s.h3.Err)
	}
	return s.h3.SendInitialData()
}

func (s *Session) ResumeApplicationState(state []byte) bool {
	// The early handshake has not yet returned the session to the caller.
	return s.h3.ResumeApplicationState(state) && s.h3.Err == nil
}

// QuicSession::OnZeroRttRejected records rejection even if TLS did not
// negotiate ALPS. The transport marks the packets for retransmission.
func (s *Session) OnZeroRTTRejected() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.h3.WasZeroRTTRejected = true
}

func (s *Session) OnAlpsData(data []byte) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.h3.OnAlpsData(data)
}

// OnStreamReset is the QuicSpdyStream callback before QuicStream
// validates the final offset and closes its read side.
func (s *Session) OnStreamReset(raw *core.Stream) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil || s.h3.Err != nil {
		return
	}
	if stream := s.getActiveStream(raw.ID()); stream != nil {
		stream.OnStreamReset()
		return
	}
	// The transport may have granted a queued request whose caller
	// has not yet attached the decoder. No headers can be blocked yet.
	if !raw.ReadState().FinReceived && s.h3.Decoder != nil {
		s.h3.Decoder.OnStreamReset(raw.ID())
	}
}

// The transport has consumed the type and dropped its lock. Register the
// receiver now. The sequencer invokes the callback only after activation,
// including for bytes buffered before the type was decoded.
func (s *Session) ProcessReadUnidirectionalPendingStream(streamType uint64, pending *core.Stream) (func() error, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return nil, s.err
	}
	stream := s.h3.ProcessReadUnidirectionalPendingStream(streamType, pending)
	if stream == nil {
		return nil, s.receiveStreamError()
	}
	return func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.err != nil {
			return s.err
		}
		s.posting = true
		stream.OnDataAvailable()
		s.posting = false
		return s.receiveStreamError()
	}, nil
}

// Closing synchronously inside the transport callback would wait for
// the packet loop itself. Return the error to QuicConnection instead.
func (s *Session) receiveStreamError() error {
	if e := s.h3.Err; e != nil {
		s.err = protocolError(e)
		return core.NewConnectionError(uint32(e.Code), e.Detail)
	}
	return nil
}

func (s *Session) MaybeBundleOpportunistically() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err == nil && s.h3.Err == nil {
		s.h3.MaybeBundleOpportunistically()
	}
}

// Application calls can wait for a close once the HTTP/3 lock is released.
// Packet callbacks propagate receiveStreamError to the transport instead.
func (s *Session) finishCallbacks() {
	e := s.h3.Err

	closeConn := e != nil && s.err == nil
	if closeConn {
		s.err = protocolError(e)
	}
	s.mu.Unlock()
	if closeConn {
		_ = s.conn.CloseWithQuicError(uint32(e.Code), e.Detail)
	}
}

func protocolError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", base.ERR_QUIC_PROTOCOL_ERROR, err)
}

// RequestStream bridges Handle::RequestStream to the blocking Go caller.
// Only a pending request releases its reservation before DoSendRequest.
func (h *SessionHandle) RequestStream(ctx context.Context, onQueued func()) error {
	if !h.IsConnected() {
		return base.ERR_CONNECTION_CLOSED
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s := h.session
	s.mu.Lock()
	rv := h.requestStream()
	if rv == base.ERR_IO_PENDING {
		rv = h.waitForStream(ctx, onQueued)
		onQueued = nil
	}
	defer s.finishCallbacks()
	if rv != nil {
		return rv
	}

	stream := h.streamRequest.stream
	if err := ctx.Err(); err != nil {
		// The transport granted credit before observing the cancellation.
		h.streamRequest.releaseStream().reset(err, qh.StreamCancelled)
		return err
	}
	if stream.err != nil {
		return stream.err
	}
	if s.h3.Err != nil {
		return protocolError(s.h3.Err)
	}
	stream.onQueued = onQueued
	return nil
}

func (h *SessionHandle) waitForStream(ctx context.Context, onQueued func()) error {
	s, r := h.session, h.streamRequest
	s.mu.Unlock()
	if onQueued != nil {
		onQueued()
	}
	raw, err := s.conn.WaitForStream(ctx, &r.transport)
	s.mu.Lock()
	if err != nil {
		if err == ctx.Err() {
			return err
		}
		return base.ERR_CONNECTION_CLOSED
	}
	if s.err != nil || s.conn.Err() != nil {
		return base.ERR_CONNECTION_CLOSED
	}
	// OnRequestCompleteSuccess transfers the stream directly to the
	// pending request. Only immediate success runs DoRequestStreamComplete.
	r.stream = s.createOutgoingReliableStreamImpl(raw).createHandle()
	return nil
}

// The QUIC packet loop is the single-thread task runner for network
// callbacks. Go callers outside that loop hold mu until their operation
// returns, so they can complete a waiting goroutine directly.
type streamTask struct {
	stream *Stream
	run    func(*Stream)
}

func (st *Stream) postTask(run func(*Stream)) {
	s := st.session
	if !s.posting {
		run(st)
		return
	}
	s.postedTasks = append(s.postedTasks, streamTask{st, run})
}

func (s *Session) RunPostedTasks() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runPostedTasks()
}

func (s *Session) runPostedTasks() {
	// DeliverInitialHeaders and the trailer notification can themselves
	// post a body notification. Keep these behind previously posted work.
	s.posting = true
	for i := 0; i < len(s.postedTasks); i++ {
		task := s.postedTasks[i]
		s.postedTasks[i] = streamTask{}
		task.run(task.stream)
	}
	s.postedTasks = s.postedTasks[:0]
	s.posting = false
}

func (s *Session) OnDatagramReceived(datagram []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.h3.OnDatagramReceived(datagram, s.getActiveStream)
	return s.receiveStreamError()
}

// Only non-static request streams are registered in active.
func (s *Session) getActiveStream(id uint64) *qh.SpdyStream {
	if stream := s.active[id]; stream != nil {
		return stream.h3
	}
	return nil
}

// Close is also used to abandon a session that was never activated.
func (s *Session) Close() error {
	return s.closeSessionOnError(net.ErrClosed, core.QUICConnectionCancelled)
}
