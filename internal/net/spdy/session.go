// Package spdy includes the stream and request interfaces used by
// HttpProxyConnectJob and the HTTP/2 and QUIC proxy sockets.

package spdy

import (
	"context"
	"net"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

type Stream interface {
	net.Conn
	CloseWrite() error
	ReadResponse(context.Context) (*common.HttpHeaderBlock, error)
}

// RequestStream has been acquired from a session but does not yet have
// request headers. Proxy authentication and the delegate run in between.
type RequestStream interface {
	Stream
	// ReadWithPendingHeaders registers a Fast Open body read before
	// waiting for the proxy delegate to accept the CONNECT response.
	ReadWithPendingHeaders([]byte, func() error) (int, error)
	SetPriority(Priority) error
	SendRequestHeaders(context.Context, *common.HttpHeaderBlock, bool) error
}

// ClientStream exposes the HTTP/2 stream state and the delegate's read queue.
type ClientStream interface {
	RequestStream
	IsClosed() bool
	IsOpen() bool
	ReadBufferEmpty() bool
}

// QUICClientStream exposes the handle queries needed by QuicProxyClientSocket
// before authentication and before deciding whether to use fast open.
type QUICClientStream interface {
	RequestStream
	IsOpen() bool
	HasBytesToRead() bool
	ReadInitialHeaders() (*common.HttpHeaderBlock, error)
}

// Session creates one SpdyStreamRequest for each HTTP/2 proxy tunnel.
type Session interface {
	NewStreamRequest() StreamRequest
}

type StreamRequest interface {
	StartRequest(context.Context, Priority, func()) error
	ReleaseStream() ClientStream
}
