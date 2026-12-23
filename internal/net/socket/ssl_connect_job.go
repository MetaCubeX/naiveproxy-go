// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/ssl_connect_job.cc in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"bytes"
	"context"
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

func isEchEnabled(client *ssl.ClientContext, hostAndPort base.HostPortPair) bool {
	return client != nil && client.IsEchEnabled(hostAndPort.Host)
}

// The direct TCP transport uses the proxy address supplied by the host.
type SSLSocketParams struct {
	HostAndPort             base.HostPortPair
	SSLConfig               ssl.SocketConfig
	NetworkAnonymizationKey base.NetworkAnonymizationKey
}

// The connection to the first proxy is always DIRECT. The host resolver
// supplies one address and optional ECH metadata, without stale results.
type sslConnectJob struct {
	ConnectJob
	client  *ssl.ClientContext
	params  SSLSocketParams
	network Network

	nextState                       sslConnectState
	nestedConnectJob                *transportConnectJob
	nestedSocket                    *base.HostStream
	sslSocket                       *ssl.Conn
	endpointResult                  ServiceEndpoint
	echRetryConfigs                 []byte
	disableLegacyCryptoWithFallback bool
}

func (network Network) NewSSLConnectJob(ctx context.Context, client *ssl.ClientContext, params SSLSocketParams) *ConnectJob {
	job := &sslConnectJob{
		ConnectJob:                      ConnectJob{Runner: client.Runner, Context: ctx},
		client:                          client,
		params:                          params,
		network:                         network,
		nextState:                       sslNone,
		disableLegacyCryptoWithFallback: true,
	}
	job.ConnectJobImpl = job
	return &job.ConnectJob
}

func (j *sslConnectJob) CloseInternal() {
	if j.nestedConnectJob != nil {
		j.nestedConnectJob.Close()
		j.nestedConnectJob = nil
	}
	_ = j.closeSocket(nil)
}

func (j *sslConnectJob) GetLoadState() base.LoadState {
	switch j.nextState {
	case sslTransportConnect:
		return base.LoadStateIdle
	case sslTransportConnectComplete:
		return j.nestedConnectJob.GetLoadState()
	case sslConnect, sslConnectComplete:
		return base.LoadStateSSLHandshake
	default:
		panic("invalid SSLConnectJob load state")
	}
}

func (j *sslConnectJob) HasEstablishedConnection() bool {
	if j.nestedConnectJob != nil {
		return j.nestedConnectJob.HasEstablishedConnection()
	}
	return j.nestedSocket != nil || j.sslSocket != nil
}

func (j *sslConnectJob) onConnectJobComplete(result error) {
	j.onIOComplete(result)
}

func (j *sslConnectJob) onIOComplete(result error) {
	rv := j.doLoop(result)
	if rv != base.ERR_IO_PENDING {
		j.NotifyDelegateOfCompletion(rv)
	}
}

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
	var endpointResultOverride *ServiceEndpoint
	if j.echRetryConfigs != nil {
		// Authenticated retry configs apply to the same server, without new DNS.
		endpointResultOverride = &j.endpointResult
	}
	j.nestedConnectJob = newTransportConnectJob(j.Context, j.network, j.Runner, endpointResultOverride)
	j.nestedConnectJob.Delegate = j.onConnectJobComplete
	return j.nestedConnectJob.Connect()
}

func (j *sslConnectJob) doTransportConnectComplete(result error) error {
	if result == nil {
		j.nextState = sslConnect
		j.nestedSocket = j.nestedConnectJob.PassSocket().(*base.HostStream)
	}
	return result
}

func (j *sslConnectJob) doSSLConnect() error {
	j.nextState = sslConnectComplete
	j.ResetTimer(sslHandshakeTimeout)
	j.endpointResult = j.nestedConnectJob.getHostResolverEndpointResult()

	sslConfig := j.params.SSLConfig
	sslConfig.NetworkAnonymizationKey = j.params.NetworkAnonymizationKey
	if isEchEnabled(j.client, j.params.HostAndPort) {
		if j.echRetryConfigs != nil {
			sslConfig.ECHConfigList = j.echRetryConfigs
		} else {
			sslConfig.ECHConfigList = j.endpointResult.ECHConfigList
		}
	}
	if j.client.ShouldAdvertiseTrustAnchorIDs() {
		sslConfig.TrustAnchorIDs = bytes.Clone(j.client.SelectAllTrustAnchorIDs())
	}
	sslConfig.ServerPaddingToRequest = j.client.RequestServerPadding()
	j.sslSocket = j.client.CreateSSLClientSocket(j.nestedSocket, j.params.HostAndPort, sslConfig)
	j.nestedSocket = nil
	j.nestedConnectJob.Close()
	j.nestedConnectJob = nil
	return j.sslSocket.Connect(j.Context, j.onIOComplete)
}

func (j *sslConnectJob) doSSLConnectComplete(result error) error {
	if err := j.Context.Err(); result != nil && err != nil {
		return err
	}
	code := base.MapSystemError(result)
	// v154 retries one legacy-crypto failure with the same TLS preferences.
	if j.disableLegacyCryptoWithFallback &&
		(code == base.ERR_CONNECTION_CLOSED || code == base.ERR_CONNECTION_RESET ||
			code == base.ERR_SSL_PROTOCOL_ERROR || code == base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH) {
		rv := j.resetStateForRestart()
		j.disableLegacyCryptoWithFallback = false
		j.nextState = j.getInitialState()
		return rv
	}
	echEnabled := isEchEnabled(j.client, j.params.HostAndPort)
	if j.echRetryConfigs == nil && code == base.ERR_ECH_NOT_NEGOTIATED && echEnabled {
		j.echRetryConfigs = j.sslSocket.GetECHRetryConfigs()
		rv := j.resetStateForRestart()
		j.nextState = j.getInitialState()
		return rv
	}
	if result == nil || base.IsCertificateError(code) {
		j.SetSocket(j.sslSocket)
		j.sslSocket = nil
	}
	return result
}

// Only the direct connection to the first proxy is used by this job.
func (j *sslConnectJob) getInitialState() sslConnectState {
	return sslTransportConnect
}

func (j *sslConnectJob) ConnectInternal() error {
	j.nextState = j.getInitialState()
	return j.doLoop(nil)
}

func (j *sslConnectJob) resetStateForRestart() error {
	j.ResetTimer(0)
	j.nestedConnectJob = nil
	// A blocking host close can outlive the parent proxy job.
	return j.closeSocket(func() {
		if j.Delegate != nil {
			j.onIOComplete(nil)
		}
	})
}

// DoSSLConnect transfers ownership from the transport job to the TLS socket.
// Only one of these sockets can be set when the job is abandoned or retried.
func (j *sslConnectJob) closeSocket(done func()) error {
	if j.nestedSocket != nil {
		socket := j.nestedSocket
		j.nestedSocket = nil
		return socket.CloseAsync(done)
	}
	if j.sslSocket != nil {
		socket := j.sslSocket
		j.sslSocket = nil
		return socket.CloseAsync(done)
	}
	return nil
}
