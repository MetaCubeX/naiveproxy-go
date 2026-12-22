// Go host binding for net/socket/stream_socket.h. Protocol sockets consume
// synchronous results inline. Only ERR_IO_PENDING arms a completion.

package base

import (
	"bufio"
	"io"
	"net"

	"github.com/metacubex/naiveproxy-go/internal/base"
)

// AsyncStream delivers one Chromium socket result at a time. A nonempty
// operation returns a positive count or an error. EOF is io.EOF. Only
// ERR_IO_PENDING transfers the buffer to the completion callback.
type AsyncStream interface {
	ReadAsync([]byte, func(int, error)) (int, error)
	WriteAsync([]byte, func(int, error)) (int, error)
	CloseWriteAsync(func(int, error)) error
}

// StreamSocket is the nonblocking transport owned by a protocol socket.
// Only the host adapter and the application endpoint expose blocking I/O.
type StreamSocket interface {
	AsyncStream
	io.Closer
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
}

// A host net.Conn may be another proxy with no pollable file descriptor.
// A blocked operation owns its buffer, never the client's network sequence.
type HostStream struct {
	net.Conn
	Runner         *base.SingleThreadTaskRunner
	pendingReadErr error
}

func (s *HostStream) Close() error {
	_ = s.CloseAsync(nil)
	return nil
}

func (s *HostStream) CloseAsync(done func()) error {
	return CloseHost(s.Runner, s.Conn, done)
}

func (s *HostStream) IsConnected() bool {
	socket, ok := s.Conn.(interface{ IsConnected() bool })
	return ok && socket.IsConnected()
}

func (s *HostStream) IsConnectedAndIdle() bool {
	socket, ok := s.Conn.(interface{ IsConnectedAndIdle() bool })
	return s.pendingReadErr == nil && ok && socket.IsConnectedAndIdle()
}

// ReadIfReadySocket and AsyncWriteSocket are optional host operations.
// A host reports a wait with (0, nil) and calls back once. ReadIfReady
// retains only the callback. WriteAsync keeps the buffer until completion.
type ReadIfReadySocket interface {
	ReadIfReady(p []byte, ready func(error)) (int, error)
}

type AsyncWriteSocket interface {
	WriteAsync(p []byte, complete func(int, error)) (int, error)
}

// BufferedInput may only be inspected while no Read owns the connection.
// Require the reader as well: Buffered alone may describe a writer.
func (s *HostStream) BufferedInput() int {
	if socket, ok := s.Conn.(interface {
		Reader() *bufio.Reader
		Buffered() int
	}); ok {
		if r := socket.Reader(); r != nil && r.Buffered() != 0 && r.Buffered() == socket.Buffered() {
			return r.Buffered()
		}
	}
	return 0
}

// HasPendingReadError allows an idle check or a write failure to take
// account of a read result already waiting for delivery.
func (s *HostStream) HasPendingReadError() bool { return s.pendingReadErr != nil }

// A host Read may supply the final bytes and their error together. Keep
// the error with the transport, even when CONNECT hands it to a new reader.
func (s *HostStream) readResult(size, n int, err error) (int, error) {
	if n < 0 || n > size {
		return 0, io.ErrUnexpectedEOF
	}
	if n > 0 && err != nil {
		s.pendingReadErr = err
		return n, nil
	}
	return n, err
}

func (s *HostStream) ReadIfReady(buf []byte, ready func(error)) (int, error) {
	if len(buf) == 0 || s.pendingReadErr != nil {
		return s.ReadAsync(buf, nil)
	}
	if socket, ok := s.Conn.(ReadIfReadySocket); ok {
		n, err := socket.ReadIfReady(buf, func(err error) {
			s.Runner.PostTask(func() { ready(err) })
		})
		if n == 0 && err == nil || err == ERR_IO_PENDING {
			return 0, ERR_IO_PENDING
		}
		if err != ERR_READ_IF_READY_NOT_IMPLEMENTED {
			return s.readResult(len(buf), n, err)
		}
	}
	if buffered := s.BufferedInput(); buffered != 0 {
		// Read only the available prefix through the host for accounting.
		if len(buf) > buffered {
			buf = buf[:buffered:buffered]
		}
		if n, err := s.Read(buf); n != 0 || err != nil {
			return s.readResult(len(buf), n, err)
		}
	}
	return 0, ERR_READ_IF_READY_NOT_IMPLEMENTED
}

func (s *HostStream) ReadAsync(buf []byte, done func(int, error)) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	if err := s.pendingReadErr; err != nil {
		s.pendingReadErr = nil
		return 0, err
	}
	size := len(buf)
	go func() {
		n, err := s.Read(buf)
		// Like bufio.Reader, tolerate empty reads without spinning forever.
		for empty := 1; n == 0 && err == nil; empty++ {
			if empty == 100 {
				err = io.ErrNoProgress
				break
			}
			n, err = s.Read(buf)
		}
		s.Runner.PostTask(func() { done(s.readResult(size, n, err)) })
	}()
	return 0, ERR_IO_PENDING
}

func hostWriteResult(size, n int, err error) (int, error) {
	if n < 0 || n > size || n == 0 && err == nil {
		return 0, io.ErrShortWrite
	}
	// A terminal failure ends the write. Never resubmit its accepted prefix.
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (s *HostStream) WriteAsync(buf []byte, done func(int, error)) (int, error) {
	if len(buf) == 0 {
		return 0, nil
	}
	size := len(buf)
	if socket, ok := s.Conn.(AsyncWriteSocket); ok {
		n, err := socket.WriteAsync(buf, func(n int, err error) {
			s.Runner.PostTask(func() { done(hostWriteResult(size, n, err)) })
		})
		if n == 0 && err == nil || err == ERR_IO_PENDING {
			return 0, ERR_IO_PENDING
		}
		return hostWriteResult(size, n, err)
	}
	go func() {
		n, err := s.Write(buf)
		s.Runner.PostTask(func() { done(hostWriteResult(size, n, err)) })
	}()
	return 0, ERR_IO_PENDING
}

func (s *HostStream) CloseWriteAsync(done func(int, error)) error {
	half, ok := s.Conn.(interface{ CloseWrite() error })
	if !ok {
		return ERR_NOT_IMPLEMENTED
	}
	go func() {
		err := half.CloseWrite()
		s.Runner.PostTask(func() { done(0, err) })
	}()
	return ERR_IO_PENDING
}

// CloseHost never calls an optional method on a dialer-supplied socket.
// A host Close may wait for another proxy. Only its continuation runs on
// the client's network sequence.
func CloseHost(runner *base.SingleThreadTaskRunner, conn io.Closer, done func()) error {
	if runner == nil {
		_ = conn.Close()
		return nil
	}
	runner.RunBlocking(func() {
		_ = conn.Close()
		if done != nil {
			runner.PostTask(done)
		}
	})
	return ERR_IO_PENDING
}
