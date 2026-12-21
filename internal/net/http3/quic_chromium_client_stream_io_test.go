package http3

import (
	"context"
	"net"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
)

// Header fixtures advance their own queue. Wire tests submit operations to
// the actual connection sequence and wait outside it.
func (s *Session) call(task func()) {
	if runner, ok := s.runner.(*chromium.SingleThreadTaskRunner); ok {
		runner.Call(task)
		return
	}
	task()
}

type testStream struct {
	*Stream
	headers chan headerResult
	closed  chan struct{}
}

type headerResult struct {
	response *common.HttpHeaderBlock
	err      error
}

func (st *testStream) IsOpen() (open bool) {
	st.session.call(func() { open = st.Stream.IsOpen() })
	return
}

func (st *testStream) SetPriority(priority spdy.Priority) (err error) {
	urgency := priority.QuicPriority()
	st.session.call(func() {
		err = st.Stream.SetPriority(core.HttpStreamPriority{Urgency: int32(urgency), Incremental: spdy.DefaultPriorityIncremental})
	})
	return
}

func (st *testStream) SendRequestHeadersAndWait(ctx context.Context, headers *common.HttpHeaderBlock, fin bool) (err error) {
	if err = ctx.Err(); err == nil {
		st.session.call(func() { err = st.WriteHeaders(headers, fin) })
	}
	return
}

// Issue exactly one ReadInitialHeaders, including in tests that send
// early data before waiting for the response.
func (st *testStream) startHeaders() (rv error) {
	st.headers = make(chan headerResult, 1)
	complete := func(response *common.HttpHeaderBlock, err error) {
		st.headers <- headerResult{response, err}
	}
	st.session.call(func() {
		var response *common.HttpHeaderBlock
		response, rv = st.ReadInitialHeaders(complete)
		if rv != base.ERR_IO_PENDING {
			complete(response, rv)
		}
	})
	return
}

func (st *testStream) ReadResponse(ctx context.Context) (*common.HttpHeaderBlock, error) {
	if st.headers == nil {
		st.startHeaders()
	}
	select {
	case r := <-st.headers:
		return r.response, r.err
	case <-st.closed:
		return nil, net.ErrClosed
	case <-ctx.Done():
		st.Close()
		return nil, ctx.Err()
	}
}

type ioResult struct {
	n   int
	err error
}

func (st *testStream) await(start func(func(int, error)) (int, error)) (int, error) {
	done := make(chan ioResult, 1)
	complete := func(n int, err error) { done <- ioResult{n, err} }
	st.session.call(func() {
		select {
		case <-st.closed:
			return
		default:
		}
		if n, rv := start(complete); rv != base.ERR_IO_PENDING {
			complete(n, rv)
		}
	})
	timeout := time.NewTimer(15 * time.Second)
	defer timeout.Stop()
	select {
	case r := <-done:
		return r.n, r.err
	case <-st.closed:
		return 0, net.ErrClosed
	case <-timeout.C:
		st.Close()
		return 0, context.DeadlineExceeded
	}
}

func (st *testStream) Read(buf []byte) (int, error) {
	return st.await(func(done func(int, error)) (int, error) {
		return st.ReadBody(buf, done)
	})
}

func (st *testStream) Write(buf []byte) (int, error) {
	return st.await(func(done func(int, error)) (int, error) {
		rv := st.WriteStreamData(buf, false, func(err error) {
			if err != nil {
				done(0, err)
			} else {
				done(len(buf), nil)
			}
		})
		if rv != nil {
			return 0, rv
		}
		return len(buf), nil
	})
}

func (st *testStream) CloseWrite() (err error) {
	st.session.call(func() { err = st.Stream.CloseWrite() })
	return
}

func (st *testStream) Close() error {
	st.session.call(func() {
		select {
		case <-st.closed:
		default:
			st.Stream.Close()
			close(st.closed)
		}
	})
	return nil
}
