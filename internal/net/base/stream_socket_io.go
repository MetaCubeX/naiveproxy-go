// Go host binding for net/socket/stream_socket.h. Protocol sockets consume
// synchronous results inline. Only ERR_IO_PENDING arms a completion.

package base

import (
	"io"
	"net"

	"github.com/metacubex/naiveproxy-go/internal/base"
)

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
	Runner *base.SingleThreadTaskRunner
}

func (s HostStream) Close() error {
	CloseHost(s.Runner, s.Conn, nil)
	return nil
}

func (s HostStream) IsConnected() bool {
	socket, ok := s.Conn.(interface{ IsConnected() bool })
	return ok && socket.IsConnected()
}

func (s HostStream) IsConnectedAndIdle() bool {
	socket, ok := s.Conn.(interface{ IsConnectedAndIdle() bool })
	return ok && socket.IsConnectedAndIdle()
}

func (s HostStream) ReadAsync(buf []byte, done func(int, error)) (int, error) {
	go func() {
		n, err := s.Read(buf)
		s.Runner.PostTask(func() { done(n, err) })
	}()
	return 0, ERR_IO_PENDING
}

func (s HostStream) WriteAsync(buf []byte, done func(int, error)) (int, error) {
	go func() {
		n, err := s.Write(buf)
		s.Runner.PostTask(func() { done(n, err) })
	}()
	return 0, ERR_IO_PENDING
}

func (s HostStream) CloseWriteAsync(done func(int, error)) error {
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
