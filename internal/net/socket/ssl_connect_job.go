// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/ssl_connect_job.cc in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
)

const sslHandshakeTimeout = 30 * time.Second

type sslConnectState uint8

const (
	sslTransportConnect sslConnectState = iota
	sslTransportConnectComplete
	_ // STATE_SOCKS_CONNECT
	_ // STATE_SOCKS_CONNECT_COMPLETE
	_ // STATE_TUNNEL_CONNECT
	_ // STATE_TUNNEL_CONNECT_COMPLETE
	sslConnect
	sslConnectComplete
	sslNone
)

// The direct TCP transport uses the proxy address supplied by the host.
type SSLSocketParams struct {
	HostAndPort             base.HostPortPair
	SSLConfig               ssl.SocketConfig
	NetworkAnonymizationKey base.NetworkAnonymizationKey
}

// The connection to the first proxy is always DIRECT. The host resolver
// supplies one address and optional ECH metadata, without stale results.
type sslConnectJob struct {
	ConnectJob[*ssl.Conn]
	state   *ConnectState
	client  *ssl.ClientContext
	params  SSLSocketParams
	network Network

	nextState                       sslConnectState
	nestedConnectJob                *tcpConnectJob
	nestedSocket                    net.Conn
	sslSocket                       *ssl.Conn
	serviceEndpointResult           ServiceEndpoint
	echRetryConfigs                 []byte
	disableLegacyCryptoWithFallback bool
}

func (network Network) ConnectSSL(ctx context.Context, state *ConnectState, client *ssl.ClientContext, params SSLSocketParams) (ssl.ClientSocket, error) {
	job := sslConnectJob{
		ConnectJob:                      ConnectJob[*ssl.Conn]{Context: ctx},
		state:                           state,
		client:                          client,
		params:                          params,
		network:                         network,
		nextState:                       sslNone,
		disableLegacyCryptoWithFallback: true,
	}
	if err := job.Connect(job.connectInternal); err != nil {
		// A proxy certificate error leaves a socket on the nested job.
		// HttpProxyConnectJob rejects it without taking the socket.
		if s := job.PassSocket(); s != nil {
			_ = s.Close()
		}
		if job.sslSocket != nil {
			_ = job.sslSocket.Close()
		}
		return nil, err
	}
	return job.PassSocket(), nil
}

// Blocking host calls resume at the matching completion state.
func (j *sslConnectJob) doLoop(result error) error {
	rv := result
	for {
		state := j.nextState
		j.nextState = sslNone
		switch state {
		case sslTransportConnect:
			rv = j.doTransportConnect()
		case sslTransportConnectComplete:
			rv = j.doTransportConnectComplete(rv)
		case sslConnect:
			rv = j.doSSLConnect()
		case sslConnectComplete:
			rv = j.doSSLConnectComplete(rv)
		default:
			panic("invalid SSLConnectJob state")
		}
		if rv == base.ERR_IO_PENDING || j.nextState == sslNone {
			return rv
		}
	}
}

func (j *sslConnectJob) doTransportConnect() error {
	j.nextState = sslTransportConnectComplete
	j.nestedConnectJob = newTCPConnectJob(j.Context, j.network, j.state)
	// Authenticated retry configs apply to the same server, without new DNS.
	if j.echRetryConfigs != nil {
		j.nestedConnectJob.endpoint = j.serviceEndpointResult
	}
	return j.nestedConnectJob.Connect(j.nestedConnectJob.connectInternal)
}

func (j *sslConnectJob) doTransportConnectComplete(result error) error {
	if result == nil {
		j.nextState = sslConnect
		j.nestedSocket = j.nestedConnectJob.PassSocket()
		j.serviceEndpointResult = j.nestedConnectJob.endpoint
	}
	return result
}

func (j *sslConnectJob) doSSLConnect() error {
	j.nextState = sslConnectComplete
	j.ResetTimer(sslHandshakeTimeout)
	sslConfig := j.params.SSLConfig
	sslConfig.NetworkAnonymizationKey = j.params.NetworkAnonymizationKey
	if j.echRetryConfigs != nil {
		sslConfig.ECHConfigList = j.echRetryConfigs
	} else {
		sslConfig.ECHConfigList = j.serviceEndpointResult.ECHConfigList
	}
	if j.client.ShouldAdvertiseTrustAnchorIDs() {
		sslConfig.TrustAnchorIDs = j.client.SelectAllTrustAnchorIDs()
	}
	j.sslSocket = j.client.CreateSSLClientSocket(j.nestedSocket, j.params.HostAndPort, sslConfig)
	j.nestedSocket = nil
	j.nestedConnectJob = nil
	j.state.set(base.LoadStateSSLHandshake, j.sslSocket != nil)
	return j.sslSocket.ConnectForProxy(j.Context)
}

func (j *sslConnectJob) doSSLConnectComplete(result error) error {
	if err := j.Context.Err(); result != nil && err != nil {
		return err
	}
	code := ssl.MapHandshakeError(result)
	// v154 retries one legacy-crypto failure with the same TLS preferences.
	if j.disableLegacyCryptoWithFallback &&
		(code == base.ERR_CONNECTION_CLOSED || code == base.ERR_CONNECTION_RESET ||
			code == base.ERR_SSL_PROTOCOL_ERROR || code == base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH) {
		j.resetStateForRestart()
		j.disableLegacyCryptoWithFallback = false
		j.nextState = j.getInitialState()
		return nil
	}
	if j.echRetryConfigs == nil && code == base.ERR_ECH_NOT_NEGOTIATED && len(j.serviceEndpointResult.ECHConfigList) != 0 {
		j.echRetryConfigs = j.sslSocket.GetECHRetryConfigs()
		j.resetStateForRestart()
		j.nextState = j.getInitialState()
		return nil
	}
	if result == nil || base.IsCertificateError(code) {
		j.SetSocket(j.sslSocket)
		j.sslSocket = nil
	}
	if result == nil || errors.Is(result, code) || code == base.ERR_FAILED || code == base.ERR_ABORTED {
		return result
	}
	return fmt.Errorf("%w: %w", code, result)
}

// Only the direct connection to the first proxy is used by this job.
func (j *sslConnectJob) getInitialState() sslConnectState {
	return sslTransportConnect
}

func (j *sslConnectJob) connectInternal() error {
	j.nextState = j.getInitialState()
	return j.doLoop(nil)
}

func (j *sslConnectJob) resetStateForRestart() {
	j.ResetTimer(0)
	j.nestedConnectJob = nil
	if j.nestedSocket != nil {
		_ = j.nestedSocket.Close()
		j.nestedSocket = nil
	}
	if j.sslSocket != nil {
		_ = j.sslSocket.Close()
		j.sslSocket = nil
	}
}
