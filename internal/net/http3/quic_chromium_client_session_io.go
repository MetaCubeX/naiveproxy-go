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

// Packet processing and HTTP/3 callbacks share the network sequence.
var _ core.ClientApplication = (*Session)(nil)

func (s *Session) openStaticStream(streamType uint64) qpack.StreamWriter {
	if stream := s.conn.OpenStaticStream(streamType); stream != nil {
		return stream
	}
	return nil
}

func (s *Session) SendInitialData() error {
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
	s.h3.WasZeroRTTRejected = true
}

func (s *Session) OnAlpsData(data []byte) string {
	return s.h3.OnAlpsData(data)
}

// OnStreamReset is the QuicSpdyStream callback before QuicStream
// validates the final offset and closes its read side.
func (s *Session) OnStreamReset(raw *core.Stream) {
	if s.err != nil || s.h3.Err != nil {
		return
	}
	if stream := s.getActiveStream(raw.ID()); stream != nil {
		stream.OnStreamReset()
		return
	}
	// A reset can arrive after the session released the request stream.
	// There is no longer a header accumulator to cancel.
	if !raw.ReadState().FinReceived && s.h3.Decoder != nil {
		s.h3.Decoder.OnStreamReset(raw.ID())
	}
}

// The transport has consumed the type. Register the
// receiver now. The sequencer invokes the callback only after activation,
// including for bytes buffered before the type was decoded.
func (s *Session) ProcessReadUnidirectionalPendingStream(streamType uint64, pending *core.Stream) (func() error, error) {
	if s.err != nil {
		return nil, s.err
	}
	stream := s.h3.ProcessReadUnidirectionalPendingStream(streamType, pending)
	if stream == nil {
		return nil, s.receiveStreamError()
	}
	return func() error {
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
	if s.err == nil && s.h3.Err == nil {
		s.h3.MaybeBundleOpportunistically()
	}
}

// Packet callbacks return receiveStreamError. Outside packet dispatch a
// local operation that failed in QPACK must request connection closure.
func (s *Session) finishCallbacks() {
	if e := s.h3.Err; e != nil && s.err == nil {
		s.err = protocolError(e)
		s.conn.RequestClose(uint32(e.Code), e.Detail)
	}
}

func protocolError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w: %w", base.ERR_QUIC_PROTOCOL_ERROR, err)
}

func (s *Session) OnDatagramReceived(datagram []byte) error {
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
