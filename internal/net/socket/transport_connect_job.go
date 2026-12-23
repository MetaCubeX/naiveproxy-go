// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/transport_connect_job.{h,cc} in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"context"
	"sync"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// TransportConnectJob::ConnectionTimeout includes resolution and connect.
const transportConnectionTimeout = 4 * time.Minute

type transportConnectState uint8

const (
	transportResolveHost transportConnectState = iota
	transportResolveHostComplete
	transportResolveHostCallbackComplete
	transportConnect
	transportConnectComplete
	transportNone
)

// The host returns one final address and its ECH metadata. Only one
// address family has a sub-job, so there is no IPv4 fallback timer.
type transportConnectJob struct {
	ConnectJob
	network        Network
	nextState      transportConnectState
	hasDNSOverride bool
	endpointResult ServiceEndpoint
	subJob         *transportConnectSubJob

	hostCalls sync.WaitGroup
}

// TransportConnectJob::Factory::CreateJob. Naive's build.sh sets
// is_cronet_build, which disables kHappyEyeballsV2 by default.
func (network Network) NewTransportConnectJob(ctx context.Context, runner *chromium.SingleThreadTaskRunner) *ConnectJob {
	return &newTransportConnectJob(ctx, network, runner, nil).ConnectJob
}

func newTransportConnectJob(ctx context.Context, network Network, runner *chromium.SingleThreadTaskRunner, endpointResultOverride *ServiceEndpoint) *transportConnectJob {
	j := &transportConnectJob{
		ConnectJob: ConnectJob{Context: ctx, Runner: runner, timeoutDuration: transportConnectionTimeout},
		network:    network,
		nextState:  transportNone,
	}
	j.ConnectJobImpl = j
	if endpointResultOverride != nil {
		j.hasDNSOverride = true
		j.endpointResult = *endpointResultOverride
	}
	return j
}

func (j *transportConnectJob) GetLoadState() base.LoadState {
	switch j.nextState {
	case transportResolveHost, transportResolveHostComplete, transportResolveHostCallbackComplete:
		return base.LoadStateResolvingHost
	case transportConnect, transportConnectComplete:
		if j.subJob != nil {
			return j.subJob.getLoadState()
		}
	}
	return base.LoadStateIdle
}

// The delegate is notified as soon as a connection is established.
func (*transportConnectJob) HasEstablishedConnection() bool { return false }

func (j *transportConnectJob) getHostResolverEndpointResult() ServiceEndpoint {
	chromium.Check(j.endpointResult.IsValid(), "missing transport endpoint")
	return j.endpointResult
}

func (j *transportConnectJob) onIOComplete(result error) {
	result = j.doLoop(result)
	if result != base.ERR_IO_PENDING {
		j.NotifyDelegateOfCompletion(result)
	}
}

func (j *transportConnectJob) doLoop(result error) error {
	rv := result
	for {
		state := j.nextState
		j.nextState = transportNone
		switch state {
		case transportResolveHost:
			rv = j.doResolveHost()
		case transportResolveHostComplete:
			rv = j.doResolveHostComplete(rv)
		case transportResolveHostCallbackComplete:
			rv = j.doResolveHostCallbackComplete()
		case transportConnect:
			rv = j.doTransportConnect()
		case transportConnectComplete:
			rv = j.doTransportConnectComplete(rv)
		default:
			panic("invalid TransportConnectJob state")
		}
		if rv == base.ERR_IO_PENDING || j.nextState == transportNone {
			return rv
		}
	}
}

func (j *transportConnectJob) doResolveHost() error {
	if j.hasDNSOverride {
		j.nextState = transportConnect
		return nil
	}
	j.nextState = transportResolveHostComplete
	return j.startResolveHost()
}

func (j *transportConnectJob) doResolveHostComplete(result error) error {
	if result != nil {
		return result
	}
	// No host resolution callback is installed for the proxy.
	j.nextState = transportResolveHostCallbackComplete
	return result
}

func (j *transportConnectJob) doResolveHostCallbackComplete() error {
	// The host selected a single route. No other routes need deduplication.
	if !j.endpointResult.IsValid() {
		return base.ERR_NAME_NOT_RESOLVED
	}
	j.nextState = transportConnect
	return nil
}

func (j *transportConnectJob) doTransportConnect() error {
	j.nextState = transportConnectComplete
	j.subJob = newTransportConnectSubJob(j.endpointResult.AddrPort, j)
	result := j.subJob.start()
	if result != base.ERR_IO_PENDING {
		return j.handleSubJobComplete(result, j.subJob)
	}
	return base.ERR_IO_PENDING
}

func (j *transportConnectJob) doTransportConnectComplete(result error) error {
	j.subJob = nil
	// No additional endpoint is available on failure.
	return result
}

func (j *transportConnectJob) handleSubJobComplete(result error, job *transportConnectSubJob) error {
	if result == nil {
		j.SetSocket(job.passSocket())
		return result
	}
	if result == base.ERR_NETWORK_IO_SUSPENDED {
		return result
	}
	j.subJob = nil
	return result
}

func (j *transportConnectJob) onSubJobComplete(result error, job *transportConnectSubJob) {
	result = j.handleSubJobComplete(result, job)
	if result != base.ERR_IO_PENDING {
		j.onIOComplete(result)
	}
}

func (j *transportConnectJob) ConnectInternal() error {
	j.nextState = transportResolveHost
	return j.doLoop(nil)
}
