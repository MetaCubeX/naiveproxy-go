// Package spdy includes the stream and request interfaces used by
// HttpProxyConnectJob and the HTTP/2 and QUIC proxy sockets.

package spdy

import (
	"context"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

type HeadersCallback func(*common.HttpHeaderBlock, error)

// StreamDelegate receives the CONNECT events of a bidirectional SPDY stream.
// The stream keeps handling DATA and flow control until OnClose.
type StreamDelegate interface {
	OnHeadersSent()
	OnHeadersReceived(*common.HttpHeaderBlock)
	OnClose(error)
}

// ClientStream exposes the HTTP/2 stream state and the delegate's read queue.
type ClientStream interface {
	base.StreamSocket
	SetDelegate(StreamDelegate)
	SetPriority(Priority) error
	SendRequestHeaders(*common.HttpHeaderBlock, bool) error
	IsClosed() bool
	IsOpen() bool
	ReadBufferEmpty() bool
}

// QUICClientStream exposes the handle queries needed by QuicProxyClientSocket
// before authentication and before deciding whether to use fast open.
type QUICClientStream interface {
	base.StreamSocket
	SetPriority(Priority) error
	IsOpen() bool
	HasBytesToRead() bool
	WriteHeaders(*common.HttpHeaderBlock, bool) error
	ReadInitialHeaders(HeadersCallback) (*common.HttpHeaderBlock, error)
}

// Session creates one SpdyStreamRequest for each HTTP/2 proxy tunnel.
type Session interface {
	NewStreamRequest() StreamRequest
}

type StreamRequest interface {
	StartRequest(context.Context, Priority, func(error)) error
	CancelRequest()
	ReleaseStream() ClientStream
}
