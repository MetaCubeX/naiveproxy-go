// Copyright 2014 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/transport_connect_sub_job.{h,cc} in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"net/netip"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

type subJobState uint8

const (
	subJobNone subJobState = iota
	subJobTransportConnect
	subJobTransportConnectComplete
	subJobDone
)

type transportConnectSubJob struct {
	parentJob       *transportConnectJob
	address         netip.AddrPort
	nextState       subJobState
	transportSocket *base.HostStream
}

func newTransportConnectSubJob(address netip.AddrPort, parentJob *transportConnectJob) *transportConnectSubJob {
	return &transportConnectSubJob{parentJob: parentJob, address: address}
}

func (j *transportConnectSubJob) start() error {
	j.nextState = subJobTransportConnect
	return j.doLoop(nil)
}

func (j *transportConnectSubJob) getLoadState() base.LoadState {
	switch j.nextState {
	case subJobTransportConnect, subJobTransportConnectComplete, subJobDone:
		return base.LoadStateConnecting
	case subJobNone:
		return base.LoadStateIdle
	}
	panic("invalid TransportConnectSubJob state")
}

func (j *transportConnectSubJob) passSocket() *base.HostStream {
	socket := j.transportSocket
	j.transportSocket = nil
	return socket
}

func (j *transportConnectSubJob) onIOComplete(result error) {
	rv := j.doLoop(result)
	if rv != base.ERR_IO_PENDING {
		j.parentJob.onSubJobComplete(rv, j)
	}
}

func (j *transportConnectSubJob) doLoop(result error) error {
	rv := result
	for {
		state := j.nextState
		j.nextState = subJobNone
		switch state {
		case subJobTransportConnect:
			rv = j.doTransportConnect()
		case subJobTransportConnectComplete:
			rv = j.doTransportConnectComplete(rv)
		default:
			panic("invalid TransportConnectSubJob state")
		}
		if rv == base.ERR_IO_PENDING || j.nextState == subJobNone || j.nextState == subJobDone {
			return rv
		}
	}
}

func (j *transportConnectSubJob) doTransportConnect() error {
	j.nextState = subJobTransportConnectComplete
	return j.connectTransportSocket()
}

func (j *transportConnectSubJob) doTransportConnectComplete(result error) error {
	j.nextState = subJobDone
	if result != nil && j.transportSocket != nil {
		_ = j.transportSocket.Close()
		j.transportSocket = nil
	}
	return result
}
