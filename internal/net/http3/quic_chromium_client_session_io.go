// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5.

package http3

import (
	"fmt"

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
		stream.OnDataAvailable()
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

// An application callback cannot wait for its own packet pump to stop.
// Packet callbacks propagate receiveStreamError to the transport instead.
func (s *Session) finishCallbacks() {
	e := s.h3.Err

	closeConn := e != nil && s.err == nil
	if closeConn {
		s.err = protocolError(e)
	}
	s.mu.Unlock()
	if closeConn {
		s.conn.RequestClose(uint32(e.Code), e.Detail)
	}
}

func protocolError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", base.ERR_QUIC_PROTOCOL_ERROR, err)
}

// The transport grants stream credit under its lock. Cancellation can
// still win before the posted completion transfers the stream to the handle.
func (r *streamRequest) postComplete(raw *core.Stream, err error) {
	h := r.session
	s := h.session
	s.runner.PostTask(func() {
		if h.streamRequest != r {
			if raw != nil {
				raw.Reset(qh.StreamCancelled)
			}
			return
		}
		s.mu.Lock()
		if err != nil || s.err != nil || s.conn.Err() != nil {
			s.finishCallbacks()
			r.onRequestCompleteFailure(base.ERR_CONNECTION_CLOSED)
			return
		}
		handle := s.createOutgoingReliableStreamImpl(raw).createHandle()
		rv := handle.err
		if rv == nil && s.h3.Err != nil {
			rv = protocolError(s.h3.Err)
		}
		s.finishCallbacks()
		if rv != nil {
			r.onRequestCompleteFailure(rv)
			return
		}
		r.onRequestCompleteSuccess(handle)
	})
}

// All notifications share the network queue, including callbacks posted
// while draining the last packet of a session.
func (st *Stream) postTask(run func(*Stream)) {
	s := st.session
	s.runner.PostTask(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		run(st)
	})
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
