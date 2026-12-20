// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go blocking calls and cancellation for net/http/http_proxy_connect_job.cc.

package http

import (
	"context"
	"net"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http2"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

// The socket pool keeps a connect job alive if its caller goes away.
// Each job captures its own parameters, including the transient key.
func (s *NetworkSession) connect(ctx context.Context, endpoint url.SchemeHostPort, key base.NetworkAnonymizationKey, state *socket.ConnectState, onQueued func()) (socket.StreamSocket, error) {
	params := s.createProxyParams(base.HostPortPairFromSchemeHostPort(endpoint), s.Chain.Length()-1, key)
	j := newHTTPProxyConnectJob(s, params, state, onQueued)
	j.Context = ctx
	if err := j.Connect(j.connectInternal); err != nil {
		if j.transportSocket != nil {
			_ = j.transportSocket.Close()
		} else if j.nestedSSLSocket != nil {
			_ = j.nestedSSLSocket.Close()
		} else if j.nestedSocket != nil {
			_ = j.nestedSocket.Close()
		}
		return nil, err
	}
	return j.PassSocket(), nil
}

type responseCallback func(context.Context, *common.HttpHeaderBlock, error) error

// SendRequestHeaders already waits for the write callback. Only a pending
// ReadInitialHeaders or OnHeadersReceived needs to block the calling goroutine.
func waitForStreamHeaders(ctx context.Context, stream spdy.Stream, onHeaders responseCallback) error {
	headers, result := stream.ReadResponse(ctx)
	return onHeaders(ctx, headers, result)
}

// ReadResponse joins two SpdyStream delegate callbacks in one channel.
// A cancelled Go wait is neither a HEADERS block nor a peer close.
func (s *spdyProxyClientSocket) onStreamResponse(ctx context.Context, headers *common.HttpHeaderBlock, err error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		if ctx.Err() != nil {
			s.nextState = spdyDisconnected
			return err
		}
		return s.onClose(err)
	}
	return s.onHeadersReceived(ctx, headers)
}

func (j *httpProxyConnectJob) notifyQueued() {
	if j.onQueued != nil {
		j.onQueued()
		j.onQueued = nil
	}
}

// Reserve the request before the idle sweep can run. The session may
// still receive GOAWAY, which StartRequest handles on the session lock.
func (s *NetworkSession) lookupSpdySession(key http2.SessionKey) (spdy.StreamRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	if session := s.SpdySessionPool.FindAvailableSession(key); session != nil {
		return session.NewStreamRequest(), nil
	}
	return nil, nil
}
