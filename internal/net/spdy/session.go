// Package spdy provides the HTTP/2 stream and request interfaces used by
// HttpProxyConnectJob and SpdyProxyClientSocket.

package spdy

import (
	"context"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

// SendStatus is the SpdySendStatus of a HEADERS or DATA write.
type SendStatus int32

const (
	MoreDataToSend SendStatus = iota
	NoMoreDataToSend
)

// StreamDelegate receives stream events until OnClose detaches it.
type StreamDelegate interface {
	OnHeadersSent()
	OnHeadersReceived(*common.HttpHeaderBlock)
	OnDataReceived(*Buffer)
	OnDataSent()
	OnTrailers(*common.HttpHeaderBlock)
	OnClose(error)
}

// ClientStream is the bidirectional SpdyStream used by a CONNECT socket.
type ClientStream interface {
	SetDelegate(StreamDelegate)
	SetPriority(base.RequestPriority)
	SendRequestHeaders(*common.HttpHeaderBlock, SendStatus) error
	SendData([]byte, SendStatus)
	IsOpen() bool
	IsLocallyClosed() bool
	Cancel(error)

	// The Go relay exposes addresses, partial writes and a local half-close.
	Transport() base.StreamSocket
	PendingSendData() *base.DrainableIOBuffer
	FinInFlight() bool
}

// Session creates one SpdyStreamRequest for each HTTP/2 proxy tunnel.
type Session interface {
	NewStreamRequest() StreamRequest
}

type StreamRequest interface {
	StartRequest(context.Context, base.RequestPriority, func(error)) error
	CancelRequest()
	ReleaseStream() ClientStream
}
