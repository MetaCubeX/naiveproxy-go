// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/client_socket_pool.{h,cc} in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"time"

	"github.com/metacubex/naiveproxy-go/internal/base"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

const usedIdleSocketTimeout = 300 * time.Second
const maxConnectRetryInterval = 250 * time.Millisecond

// These are the only LoadFlags passed to InitSocketHandleForHttpRequest.
type LoadFlags int

const (
	LoadNormal       LoadFlags = 0
	LoadIgnoreLimits LoadFlags = 1 << 10
)

// All destinations have scheme http. Privacy mode, secure DNS policy and
// network handle are fixed for every request through a single proxy.
type GroupID struct {
	destination             url.SchemeHostPort
	networkAnonymizationKey base.Token
}

// NewGroupID captures the destination and transient partition before the
// pool is selected. Naive enables partitioning for every connection.
func NewGroupID(destination url.SchemeHostPort, key netbase.NetworkAnonymizationKey) (GroupID, error) {
	token, err := key.Token()
	if err != nil {
		return GroupID{}, err
	}
	return GroupID{destination: destination, networkAnonymizationKey: token}, nil
}

// GroupId uses the field order in net/socket/client_socket_pool.h.
// For transient sites only the opaque origin's nonce varies in the key.
func (id GroupID) less(other GroupID) bool {
	if id.destination != other.destination {
		return id.destination.Less(other.destination)
	}
	return id.networkAnonymizationKey.Less(other.networkAnonymizationKey)
}

// Naive requests a tunnel through one fixed proxy. The ConnectFunc binds
// its endpoint, network anonymization key, proxy parameters and delegate.
func (p *Pool) createConnectJob(request *Request, delegate *group) *poolConnectJob {
	job := &poolConnectJob{
		ConnectJob:  ConnectJob[StreamSocket]{Runner: p.runner, Context: JobValues{request.ctx}},
		priority:    request.priority,
		connectFunc: request.connect,
		pool:        p,
	}
	job.Delegate = func(result error) { delegate.onConnectJobComplete(result, job) }
	return job
}

func (p *Pool) expandability() socketPoolExpandability { return p.poolExpandability }

// The fixed proxy cap has zero additional capacity. Both transitions
// resolve in NextExpandabilityCommonImpl, but only at the corresponding
// allocation and release sites. A slot in use does not change the stored
// state until the next transition.
func (p *Pool) updateExpandabilityBeforeAllocation() {
	p.poolExpandability = nextExpandabilityCommonImpl(p.socketsInUse(), p.socketSoftCap)
}

func (p *Pool) updateExpandabilityAfterRelease() {
	p.poolExpandability = nextExpandabilityCommonImpl(p.socketsInUse(), p.socketSoftCap)
}

func (p *Pool) resetExpandability() { p.poolExpandability = uncapped }
