package testutil

import (
	"net"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
)

// SSLClientSocket supplies TLS metadata for in-memory HTTP/2 wire tests.
type SSLClientSocket struct {
	net.Conn
	ALPS      []byte
	Runner    *chromium.SingleThreadTaskRunner
	transport base.HostStream
}

func (s *SSLClientSocket) IsConnectedAndIdle() bool        { return false }
func (s *SSLClientSocket) IsConnected() bool               { return true }
func (s *SSLClientSocket) NegotiatedProtocol() string      { return "h2" }
func (s *SSLClientSocket) PeerApplicationSettings() []byte { return s.ALPS }
func (s *SSLClientSocket) GetSSLInfo(info *ssl.Info) bool {
	info.ConnectionStatus = 6<<20 | 0x1301 // TLS 1.3, TLS_AES_128_GCM_SHA256
	return true
}
func (s *SSLClientSocket) ReadIfReady([]byte, func(int, error)) (int, error) {
	return 0, base.ERR_READ_IF_READY_NOT_IMPLEMENTED
}

func (s *SSLClientSocket) hostStream() *base.HostStream {
	if s.transport.Conn == nil {
		s.transport = base.HostStream{Conn: s.Conn, Runner: s.Runner}
	}
	return &s.transport
}

func (s *SSLClientSocket) ReadAsync(b []byte, done func(int, error)) (int, error) {
	return s.hostStream().ReadAsync(b, done)
}

func (s *SSLClientSocket) WriteAsync(b []byte, done func(int, error)) (int, error) {
	return s.hostStream().WriteAsync(b, done)
}

func (s *SSLClientSocket) CloseWriteAsync(func(int, error)) error {
	return base.ERR_NOT_IMPLEMENTED
}
