// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_proxy_client_socket.cc and net/quic/quic_proxy_client_socket.cc (pending headers) in NaiveProxy v154.0.8037.49-5.

package http

import (
	"fmt"
	"io"
	"net"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// The two proxy sockets use std::optional<bool> read_headers_pending_.
// The header callbacks test presence. OnIOComplete tests equality to false.
type optionalBool uint8

const (
	optionalUnset optionalBool = iota
	optionalFalse
	optionalTrue
)

// The proxy socket owns the header callback. A Go body read can arrive
// during Fast Open and must keep its buffer until that callback runs.
type proxySocketIO struct {
	base.StreamSocket
	readHeadersPending optionalBool
	readBuf            []byte
	readCallback       func(int, error)
	err                error
	closed             bool
}

// Publish the result before invoking a callback that can disconnect us.
func (s *proxySocketIO) completeHeaders(err error) {
	s.err = err
	if done := s.readCallback; done != nil {
		buf := s.readBuf
		s.readCallback, s.readBuf = nil, nil
		if err != nil {
			done(0, err)
		} else if n, rv := s.StreamSocket.ReadAsync(buf, done); rv != base.ERR_IO_PENDING {
			done(n, rv)
		}
	}
	if err != nil {
		_ = s.Close()
	}
}

func (s *proxySocketIO) Close() error {
	if s.closed {
		return nil
	}
	if s.err == nil {
		s.err = net.ErrClosed
	}
	s.readCallback, s.readBuf = nil, nil
	s.closed = true
	return s.StreamSocket.Close()
}

// Both proxy sockets reject new I/O in STATE_DISCONNECTED. Keep the
// response error as a cause so a Go caller can still diagnose the refusal.
// A closed SPDY stream continues returning EOF to readers.
func (c *proxySocketIO) completedError(read bool) error {
	if c.err == nil || c.err == net.ErrClosed {
		return c.err
	}
	if c.err == io.EOF {
		if read {
			return io.EOF
		}
		return base.ERR_SOCKET_NOT_CONNECTED
	}
	return fmt.Errorf("%w: %w", base.ERR_SOCKET_NOT_CONNECTED, c.err)
}

func (s *proxySocketIO) ReadAsync(buf []byte, done func(int, error)) (int, error) {
	if err := s.completedError(true); err != nil {
		return 0, err
	}
	if s.readHeadersPending == optionalTrue {
		s.readBuf, s.readCallback = buf, done
		return 0, base.ERR_IO_PENDING
	}
	return s.StreamSocket.ReadAsync(buf, done)
}

func (s *proxySocketIO) WriteAsync(buf []byte, done func(int, error)) (int, error) {
	if err := s.completedError(false); err != nil {
		return 0, err
	}
	return s.StreamSocket.WriteAsync(buf, done)
}

func (s *proxySocketIO) CloseWriteAsync(done func(int, error)) error {
	if err := s.completedError(false); err != nil {
		return err
	}
	return s.StreamSocket.CloseWriteAsync(done)
}
