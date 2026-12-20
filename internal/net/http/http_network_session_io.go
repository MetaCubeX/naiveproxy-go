// Go bindings for HttpNetworkSession and its session handles.

package http

import "github.com/metacubex/naiveproxy-go/internal/net/socket"

// ClientSocketFactory adapts Chromium's nested jobs to blocking host I/O.
type clientSocketFactory struct{ socket.Network }

func NewClientSocketFactory(network socket.Network) ClientSocketFactory {
	return &clientSocketFactory{network}
}

func (f *clientSocketFactory) DatagramNetwork() socket.Network {
	return f.Network
}

func (s *NetworkSession) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}
