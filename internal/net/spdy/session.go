// Package spdy provides the HTTP/2 stream and request interfaces used by
// HttpProxyConnectJob and SpdyProxyClientSocket.

package spdy

import (
	"context"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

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
	FailPendingRead(error)
	SetPriority(Priority) error
	SendRequestHeaders(*common.HttpHeaderBlock, bool) error
	IsClosed() bool
	IsOpen() bool
	ReadBufferEmpty() bool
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
