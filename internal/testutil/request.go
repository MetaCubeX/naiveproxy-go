package testutil

import (
	"context"
	"strconv"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

// Request describes a single exchange with the HTTP/2 or HTTP/3 test peer.
type Request struct {
	Headers   common.Headers
	Priority  spdy.Priority
	EndStream bool
	OnQueued  func()
}

type clientSession interface {
	RequestStream(context.Context, func()) (spdy.RequestStream, error)
}

func OpenRequest(ctx context.Context, s clientSession, req Request) (spdy.Stream, error) {
	if !req.Priority.Valid() {
		return nil, base.ERR_INVALID_ARGUMENT
	}
	st, err := s.RequestStream(ctx, req.OnQueued)
	if err != nil {
		return nil, err
	}
	err = st.SetPriority(spdy.DefaultPriority)
	if err == nil && req.Priority != spdy.DefaultPriority {
		err = st.SetPriority(req.Priority)
	}
	if err == nil {
		err = st.SendRequestHeaders(ctx, headerblock.New(req.Headers), req.EndStream)
	}
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	return st, nil
}

// Response is the test peer's convenient view of the header block and stream.
type Response struct {
	StatusCode int
	Headers    common.Headers
	Body       spdy.Stream
}

func ReadResponse(ctx context.Context, st spdy.Stream) (*Response, error) {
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
