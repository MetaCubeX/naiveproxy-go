// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/tcp_connect_job.cc in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"context"
	"net/netip"
	"sync"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// TcpConnectJob::ConnectionTimeout includes both resolution and connect.
const tcpConnectionTimeout = 4 * time.Minute

// The resolver supplies one final service endpoint with at most one IP.
// There is no stale result or second address family to race.
type tcpConnectionState struct {
	primaryConnector     *tcpConnector
	currentEndpointIndex int
}

type tcpConnectJob struct {
	ConnectJob
	network                  Network
	endpoint                 ServiceEndpoint
	finalServiceEndpoint     *ServiceEndpoint
	dnsRequestComplete       bool
	freshState               tcpConnectionState
	attemptedAddress         netip.AddrPort
	lastAttempt              error
	hasEstablishedConnection bool

	hostCalls sync.WaitGroup
}

// HappyEyeballsV2 uses the same TCP job for a plain proxy and for the
// nested transport of an SSLConnectJob. Only the fresh connector is needed.
func newTCPConnectJob(ctx context.Context, network Network, runner *chromium.SingleThreadTaskRunner) *tcpConnectJob {
	job := &tcpConnectJob{
		ConnectJob: ConnectJob{Context: ctx, Runner: runner, timeoutDuration: tcpConnectionTimeout},
		network:    network,
	}
	job.ConnectJobImpl = job
	job.freshState.primaryConnector = &tcpConnector{parent: job, nextState: waitForIPEndPoint}
	return job
}

func (j *tcpConnectJob) GetLoadState() base.LoadState {
	if j.freshState.primaryConnector == nil {
		return base.LoadStateIdle
	}
	return j.freshState.primaryConnector.getLoadState()
}

func (j *tcpConnectJob) HasEstablishedConnection() bool {
	return j.hasEstablishedConnection
}

// A successful connector has verified the single final resolution.
// Transfer its HTTPS metadata with the chosen address to SSLConnectJob.
func (j *tcpConnectJob) passServiceEndpoint() ServiceEndpoint {
	chromium.Check(j.finalServiceEndpoint != nil, "no connected service endpoint")
	endpoint := *j.finalServiceEndpoint
	j.finalServiceEndpoint = nil
	return endpoint
}

func (j *tcpConnectJob) ConnectInternal() error {
	// The host resolver always completes asynchronously. A retry with an
	// endpoint override has the same final result synchronously.
	if !j.endpoint.IsValid() {
		return j.startServiceEndpointRequest()
	}
	return j.doServiceEndpointsUpdated(nil)
}

func (j *tcpConnectJob) doServiceEndpointsUpdated(dnsRequestFinalResult error) error {
	j.freshState.currentEndpointIndex = 0
	j.dnsRequestComplete = true
	if dnsRequestFinalResult != nil {
		j.lastAttempt = nil
		return j.setDone(dnsRequestFinalResult, nil)
	}
	return j.doTryAdvanceWaitingConnectors()
}

func (j *tcpConnectJob) doTryAdvanceWaitingConnectors() error {
	if !isStateDone(&j.freshState) {
		return j.advanceConnectionState(&j.freshState)
	}
	return base.ERR_IO_PENDING
}

func (j *tcpConnectJob) doConnectorComplete(result error, connector *tcpConnector) error {
	if result == nil || result == base.ERR_NETWORK_IO_SUSPENDED {
		return j.setDone(result, connector)
	}
	freshDone := isStateDone(&j.freshState) && (j.freshState.primaryConnector != nil || j.dnsRequestComplete)
	if freshDone {
		return j.setDone(result, connector)
	}
	return base.ERR_IO_PENDING
}

func (j *tcpConnectJob) onServiceEndpointRequestFinished(rv error) {
	j.notifyDelegateIfDone(j.doServiceEndpointsUpdated(rv))
}

func (j *tcpConnectJob) onConnectorComplete(result error, connector *tcpConnector) {
	rv := j.doConnectorComplete(result, connector)
	if rv != base.ERR_IO_PENDING {
		j.NotifyDelegateOfCompletion(rv)
	}
}

func (j *tcpConnectJob) advanceConnectionState(state *tcpConnectionState) error {
	if state.primaryConnector != nil && !state.primaryConnector.isDone() {
		rv := state.primaryConnector.tryAdvanceState()
		if rv != base.ERR_IO_PENDING {
			rv = j.doConnectorComplete(rv, state.primaryConnector)
			if rv != base.ERR_IO_PENDING {
				return rv
			}
		}
	}
	return base.ERR_IO_PENDING
}

func (j *tcpConnectJob) getNextIPEndPoint() (netip.AddrPort, error) {
	state := &j.freshState
	// The endpoint is usable for either family. Revisit it on failure
	// before moving past it, just as with a set of attempted addresses.
	for state.currentEndpointIndex < 1 {
		if j.endpoint.IsValid() && j.attemptedAddress != j.endpoint.AddrPort {
			j.attemptedAddress = j.endpoint.AddrPort
			return j.endpoint.AddrPort, nil
		}
		state.currentEndpointIndex++
	}
	if j.dnsRequestComplete {
		return netip.AddrPort{}, base.ERR_NAME_NOT_RESOLVED
	}
	return netip.AddrPort{}, base.ERR_IO_PENDING
}

// Only one address is returned. The service metadata is immutable once
// resolution finishes and stays on the job until SSL takes the result.
func (j *tcpConnectJob) findServiceEndpoint(ipEndpoint netip.AddrPort) *ServiceEndpoint {
	if j.endpoint.IsValid() && j.endpoint.AddrPort == ipEndpoint {
		return &j.endpoint
	}
	return nil
}

func (j *tcpConnectJob) resetConnectionState(state *tcpConnectionState) {
	state.primaryConnector = nil
	state.currentEndpointIndex = 0
}

func isStateDone(state *tcpConnectionState) bool {
	return state.primaryConnector == nil || state.primaryConnector.isDone()
}

func (j *tcpConnectJob) setDone(result error, connector *tcpConnector) error {
	if result == nil {
		j.SetSocket(&base.HostStream{Conn: connector.passSocket(), Runner: j.Runner})
		j.finalServiceEndpoint = connector.passFinalServiceEndpoint()
	} else {
		// Exhaustion reports the last real connect error, even though
		// GetNextIPEndPoint itself returned ERR_NAME_NOT_RESOLVED.
		if j.lastAttempt == nil {
			j.lastAttempt = result
		}
		result = j.lastAttempt
	}
	j.resetConnectionState(&j.freshState)
	return result
}

func (j *tcpConnectJob) notifyDelegateIfDone(result error) {
	if result != base.ERR_IO_PENDING {
		j.NotifyDelegateOfCompletion(result)
	}
}
