// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/ssl_client_socket.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"net"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// ClientSocket is the StreamSocket surface of a TLS connection used by
// HttpProxyConnectJob and SpdySession.
type ClientSocket interface {
	base.StreamSocket
	// ERR_IO_PENDING retains only the callback. Zero bytes with no error means EOF.
	ReadIfReady(p []byte, ready func(error)) (int, error)
	CancelReadIfReady() error
	IsConnected() bool
	IsConnectedAndIdle() bool
	NegotiatedProtocol() string
	PeerApplicationSettings() []byte
	GetSSLInfo(*Info) bool
}

func serializeNextProtos(nextProtos []string) []byte {
	var wireProtos []byte
	for _, proto := range nextProtos {
		if len(proto) > 255 {
			continue
		}
		if len(proto) == 0 {
			continue
		}
		wireProtos = append(wireProtos, byte(len(proto)))
		wireProtos = append(wireProtos, proto...)
	}
	return wireProtos
}

// CreateSSLClientSocket takes ownership of the transport. Its caller
// connects the TLS socket and must close it even if the handshake fails.
func (c *ClientContext) CreateSSLClientSocket(conn net.Conn, hostAndPort base.HostPortPair, config SocketConfig) *Conn {
	return newSSLClientSocket(c, conn, hostAndPort, config)
}
