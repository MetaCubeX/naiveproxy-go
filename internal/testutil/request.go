package testutil

import (
	"context"
	"io"
	"net"
	"strconv"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

// NewTaskRunner starts a network sequence for a test without a Proxy.
// The caller is responsible for closing it.
func NewTaskRunner() *chromium.SingleThreadTaskRunner {
	executor := chromium.NewSingleThreadTaskExecutor()
	go executor.Run()
	return executor.TaskRunner()
}

// Await runs one operation on the network sequence. The test goroutine
// waits for either a synchronous result or the pending callback.
func Await[T any](runner *chromium.SingleThreadTaskRunner, start func(func(T, error)) (T, error)) (value T, rv error) {
	ready := make(chan struct{})
	runner.PostTask(func() {
		value, rv = start(func(v T, err error) {
			value, rv = v, err
			close(ready)
		})
		if rv != base.ERR_IO_PENDING {
			close(ready)
		}
	})
	<-ready
	return value, rv
}

// The peer tests use a blocking view of a single protocol stream.
type Stream interface {
	io.ReadWriteCloser
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	CloseWrite() error
	ReadResponse(context.Context) (*common.HttpHeaderBlock, error)
}

type RequestStream interface {
	Stream
	SetPriority(spdy.Priority) error
	SendRequestHeadersAndWait(context.Context, *common.HttpHeaderBlock, bool) error
}

// Request describes a single exchange with the HTTP/2 or HTTP/3 test peer.
type Request struct {
	Headers   common.Headers
	Priority  spdy.Priority
	EndStream bool
	OnQueued  func()
}

type clientSession interface {
	RequestStream(context.Context, func()) (RequestStream, error)
}

func OpenRequest(ctx context.Context, s clientSession, req Request) (Stream, error) {
	if !req.Priority.Valid() {
		return nil, base.ERR_INVALID_ARGUMENT
	}
	// A blocked request is visible as soon as it queues for stream credit.
	// An immediate request is visible after it sends its headers.
	signalQueued := func() {
		if req.OnQueued != nil {
			req.OnQueued()
			req.OnQueued = nil
		}
	}
	st, err := s.RequestStream(ctx, signalQueued)
	if err != nil {
		return nil, err
	}
	err = st.SetPriority(spdy.DefaultPriority)
	if err == nil && req.Priority != spdy.DefaultPriority {
		err = st.SetPriority(req.Priority)
	}
	if err == nil {
		err = st.SendRequestHeadersAndWait(ctx, headerblock.New(req.Headers), req.EndStream)
	}
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	signalQueued()
	return st, nil
}

// Response is the test peer's convenient view of the header block and stream.
type Response struct {
	StatusCode int
	Headers    common.Headers
	Body       Stream
}

func ReadResponse(ctx context.Context, st Stream) (*Response, error) {
	block, err := st.ReadResponse(ctx)
	if err != nil {
		return nil, err
	}
	it := block.Find(":status")
	if it == nil {
		return nil, base.ERR_INCOMPLETE_HTTP2_HEADERS
	}
	code, err := strconv.Atoi(it.Value())
	if err != nil {
		return nil, err
	}
	return &Response{StatusCode: code, Headers: headerblock.Consolidated(block), Body: st}, nil
}

func RoundTrip(ctx context.Context, s clientSession, req Request) (*Response, error) {
	st, err := OpenRequest(ctx, s, req)
	if err != nil {
		return nil, err
	}
	resp, err := ReadResponse(ctx, st)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	return resp, nil
}
