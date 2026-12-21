// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Completion callbacks and host cancellation for net/http/http_proxy_connect_job.cc.

package http

import (
	"context"
	"net"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

// The socket pool keeps a connect job alive if its caller goes away.
// Each job captures its own parameters, including the transient key.
func (s *NetworkSession) startConnect(ctx context.Context, endpoint url.SchemeHostPort, key base.NetworkAnonymizationKey, state *socket.ConnectState, callback socket.ConnectCallback) (socket.StreamSocket, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	params := s.createProxyParams(base.HostPortPairFromSchemeHostPort(endpoint), s.Chain.Length()-1, key)
	j := newHTTPProxyConnectJob(s, params, state)
	j.Context = ctx
	j.Delegate = func(rv error) { callback(j.takeResult(rv)) }
	rv := j.Connect(j.connectInternal)
	if rv == base.ERR_IO_PENDING {
		return nil, rv
	}
	return j.takeResult(rv)
}

// The nested dial already observes cancellation. Start watching the job's
// context when it switches to the tunnel timer, before requesting a stream.
func (j *httpProxyConnectJob) resetTunnelTimer() {
	j.ResetTimer(httpProxyConnectJobTunnelTimeout())
	if j.Delegate != nil {
		j.stopWatching = j.session.Runner.WatchCancellation(j.Context, j.NotifyDelegateOfCompletion)
	}
}

func (j *httpProxyConnectJob) takeResult(rv error) (socket.StreamSocket, error) {
	if j.stopWatching != nil {
		j.stopWatching()
		j.stopWatching = nil
	}
	if err := j.Context.Err(); err != nil {
		rv = err
	}
	conn := j.PassSocket()
	if rv != nil {
		if j.spdyStreamRequest != nil {
			j.spdyStreamRequest.CancelRequest()
		}
		if j.quicSessionRequest != nil {
			j.session.quicSessionPool.CancelRequest(j.quicSessionRequest)
		}
		if j.quicSession != nil {
			j.quicSession.CancelRequest()
		}
		switch {
		case conn != nil:
			_ = conn.Close()
		case j.transportSocket != nil:
			_ = j.transportSocket.Close()
		case j.nestedSocket != nil:
			_ = j.nestedSocket.Close()
		}
		return nil, rv
	}
	return conn, nil
}

func (j *httpProxyConnectJob) onTCPConnectComplete(conn net.Conn, rv error) {
	j.setTransportSocket(conn)
	j.onConnectJobComplete(rv)
}

func (j *httpProxyConnectJob) onSSLConnectComplete(conn ssl.ClientSocket, rv error) {
	j.nestedSocket = conn
	j.onConnectJobComplete(rv)
}

func (j *httpProxyConnectJob) setTransportSocket(conn net.Conn) {
	if conn != nil {
		j.nestedSocket = base.HostStream{Conn: conn, Runner: j.session.Runner}
	}
}
