// Go bindings for HttpNetworkSession and its session handles.

package http

import "github.com/metacubex/naiveproxy-go/internal/net/socket"

// All nested connection jobs resume on the owning network sequence.
type clientSocketFactory struct{ socket.Network }

func NewClientSocketFactory(network socket.Network) ClientSocketFactory {
	return &clientSocketFactory{network}
}

func (f *clientSocketFactory) DatagramNetwork() socket.Network {
	return f.Network
}
