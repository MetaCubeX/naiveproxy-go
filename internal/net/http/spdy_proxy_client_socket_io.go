// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go socket ownership and half-close support for SpdyProxyClientSocket.

package http

import (
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

func (s *spdyProxyClientSocket) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	s.disconnect()
	return nil
}

func (s *spdyProxyClientSocket) CloseWriteAsync(done func(int, error)) error {
	if s.nextState == spdyDisconnected {
		return disconnectedError(s.err)
	}
	st := s.spdyStream
	if s.finComplete || st != nil && st.IsLocallyClosed() {
		return nil
	}
	if st == nil {
		return s.writeError()
	}
	// The relay drains DATA before requesting FIN. Reuse the same write
	// completion slot, including when a peer END_STREAM already queued FIN.
	if s.writeCallback != nil {
		return base.ERR_UNEXPECTED
	}
	s.maybeSendEndStream()
	s.writeCallback = func(_ int, err error) {
		if err != nil {
			err = s.writeError()
		}
		done(0, err)
	}
	return base.ERR_IO_PENDING
}

// ErrResponseComplete marks a failed upload whose response can still be read.
var ErrResponseComplete = errors.New("http2: response complete")

func (s *spdyProxyClientSocket) uploadError(err error) error {
	// The automatic FIN may still be in flight, or OnClose may already
	// have detached the stream. In both cases the socket retains the DATA.
	if err != nil && !s.closed && s.err == nil && s.response.headers != nil &&
		(s.endStreamState == endStreamSent || s.spdyStream == nil) {
		return fmt.Errorf("%w: %w", err, ErrResponseComplete)
	}
	return err
}

func (s *spdyProxyClientSocket) LocalAddr() net.Addr { return s.transport.LocalAddr() }

func (s *spdyProxyClientSocket) RemoteAddr() net.Addr { return s.transport.RemoteAddr() }

func (s *spdyProxyClientSocket) writeError() error {
	if s.closed {
		return net.ErrClosed
	}
	if s.err != nil {
		return s.err
	}
	return io.ErrClosedPipe
}
