// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/transport_client_socket_pool.cc in NaiveProxy v154.0.8037.49-5.

// Package socket schedules connection requests against the proxy socket pool.
package socket

import (
	"container/list"
	"context"
	"net"
	"sort"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// Assigning a job changes the priority of work in progress. A completed
// socket still goes to the first request in the queue.
type Request struct {
	handle        *ClientSocketHandle
	priority      base.RequestPriority
	respectLimits bool
	ctx           context.Context
	createJob     ConnectJobFactory
	job           *ConnectJob
}

func (r *Request) assignJob(job *ConnectJob) {
	r.job = job
	if r.job.priority != r.priority {
		r.job.changePriority(r.priority)
	}
}

func (r *Request) releaseJob() *ConnectJob {
	job := r.job
	r.job = nil
	return job
}

type idleSocket struct {
	socket    StreamSocket
	startTime time.Time
}

// Every request binds ClientSocketHandle.onIOComplete. Only the handle
// owns the user's callback.
type callbackResultPair struct {
	handle *ClientSocketHandle
	result error
}

type Pool struct {
	runner            *chromium.SingleThreadTaskRunner
	socketSoftCap     int
	poolExpandability socketPoolExpandability

	groupMap              []*group
	pendingCallbackMap    map[*ClientSocketHandle]*callbackResultPair
	idleSocketCount       int
	connectingSocketCount int
	handedOutSocketCount  int
	maxSocketsPerGroup    int
	usedIdleSocketTimeout time.Duration

	closed bool
}

func newPool(runner *chromium.SingleThreadTaskRunner, socketSoftCap, maxSocketsPerGroup int, usedIdleTimeout time.Duration) *Pool {
	return &Pool{
		runner:                runner,
		socketSoftCap:         socketSoftCap,
		maxSocketsPerGroup:    maxSocketsPerGroup,
		usedIdleSocketTimeout: usedIdleTimeout,
		pendingCallbackMap:    make(map[*ClientSocketHandle]*callbackResultPair),
	}
}

func (p *Pool) requestSocket(id GroupID, request *Request) error {
	if p.closed {
		return net.ErrClosed
	}
	p.cleanupIdleSockets(false)
	rv := p.requestSocketInternal(id, request)
	if rv != base.ERR_IO_PENDING {
		chromium.Check(!request.handle.initialized, "socket handle already initialized")
	} else {
		g := p.getOrCreateGroup(id)
		request.handle.group = g
		g.insertUnboundRequest(request)
	}
	return rv
}

// No preconnect requests or layered socket pools are registered.
// A reused session can complete Connect without posting another task.
func (p *Pool) requestSocketInternal(id GroupID, request *Request) error {
	handle := request.handle
	p.updateExpandabilityBeforeAllocation()
	_, g := p.findGroup(id)
	if g != nil {
		if p.assignIdleSocketToRequest(request, g) {
			return nil
		}
		if !g.hasAvailableSocketSlot(p.maxSocketsPerGroup) && request.respectLimits {
			return base.ERR_IO_PENDING
		}
	}
	if p.expandability() == capped && request.respectLimits {
		if p.idleSocketCount == 0 {
			return base.ERR_IO_PENDING
		}
		for p.idleSocketCount > 0 {
			closed := p.closeOneIdleSocketExceptInGroup(g)
			if !closed {
				break
			}
			p.updateExpandabilityBeforeAllocation()
			if p.expandability() == uncapped {
				break
			}
		}
		if p.expandability() == capped {
			return base.ERR_IO_PENDING
		}
	}
	g = p.getOrCreateGroup(id)
	connectJob := p.createConnectJob(request, g)
	rv := connectJob.Connect()
	if rv == base.ERR_IO_PENDING {
		if g.isEmpty() {
			g.startBackupJobTimer()
		}
		g.addJob(connectJob)
		p.connectingSocketCount++
		return rv
	}

	// The local ConnectJob lives through HandOutSocket and RemoveGroup.
	defer connectJob.Close()
	socket := connectJob.PassSocket()
	if socket != nil {
		p.handOutSocket(socket, handle, g)
	}
	if g.isEmpty() {
		p.removeGroup(g)
	}
	return rv
}

// Every socket here has sent a CONNECT or preamble. There is no unused
// preconnect socket. Choose the last usable one after scanning the list.
func (p *Pool) assignIdleSocketToRequest(request *Request, g *group) bool {
	idleSockets := &g.idleSockets
	var idleSocketIt *list.Element
	for it := idleSockets.Front(); it != nil; {
		if !it.Value.(*idleSocket).isUsable() {
			p.idleSocketCount--
			it = g.eraseIdleSocket(it)
			continue
		}
		idleSocketIt = it
		it = it.Next()
	}
	if idleSocketIt != nil {
		p.idleSocketCount--
		socket := idleSocketIt.Value.(*idleSocket).socket
		idleSockets.Remove(idleSocketIt)
		p.handOutSocket(socket, request.handle, g)
		return true
	}
	return false
}

func (p *Pool) cancelRequest(handle *ClientSocketHandle, cancelConnectJob bool) bool {
	g := handle.group
	if pending := p.pendingCallbackMap[handle]; pending != nil {
		delete(p.pendingCallbackMap, handle)
		if socket := handle.passSocket(); socket != nil {
			disconnect := false
			if pending.result != nil {
				disconnect = true
			} else if cancelConnectJob {
				disconnect = g.unboundRequests.Empty()
			}
			if disconnect {
				_ = socket.Close()
			}
			p.releaseSocket(g, socket, disconnect)
		}
		return true
	}
	if g == nil || g.findAndRemoveUnboundRequest(handle) == nil {
		return false
	}
	reachedLimit := p.expandability() == capped
	if g.jobs.Len() > g.unboundRequests.Size() && (cancelConnectJob || reachedLimit) {
		p.removeConnectJob(g.jobs.Front().Value.(*ConnectJob), g)
		if g.isEmpty() {
			p.removeGroup(g)
		}
		p.updateExpandabilityAfterRelease()
		if reachedLimit {
			p.checkForStalledSocketGroups()
		}
	} else if g.isEmpty() {
		// A request can be canceled while stalled, before it has any job.
		p.removeGroup(g)
	}
	return true
}

func (p *Pool) CloseIdleSockets() {
	p.cleanupIdleSockets(true)
}

func (p *Pool) socketsInUse() int {
	return p.handedOutSocketCount + p.connectingSocketCount + p.idleSocketCount
}

func (s *idleSocket) isUsable() bool { return s.socket.IsConnectedAndIdle() }

// The sorted Go slice uses the lower bound as the insertion point.
func (p *Pool) findGroup(id GroupID) (int, *group) {
	i := sort.Search(len(p.groupMap), func(i int) bool { return !p.groupMap[i].id.less(id) })
	if i < len(p.groupMap) && p.groupMap[i].id == id {
		return i, p.groupMap[i]
	}
	return i, nil
}

func (p *Pool) getOrCreateGroup(id GroupID) *group {
	i, existing := p.findGroup(id)
	if existing != nil {
		return existing
	}
	g := newGroup(id, p)
	p.groupMap = append(p.groupMap, nil)
	copy(p.groupMap[i+1:], p.groupMap[i:])
	p.groupMap[i] = g
	return g
}

func (p *Pool) removeGroup(g *group) {
	i, found := p.findGroup(g.id)
	chromium.Check(found == g, "socket group not in pool")
	p.removeGroupAt(i)
}

// The successor returned by map::erase occupies the erased index.
func (p *Pool) removeGroupAt(i int) int {
	copy(p.groupMap[i:], p.groupMap[i+1:])
	last := len(p.groupMap) - 1
	p.groupMap[last] = nil
	p.groupMap = p.groupMap[:last]
	return i
}

// Go's Close also destroys the protocol socket. Still release the slot
// and check the socket in the usual order after an explicit disconnect.
func (p *Pool) releaseSocket(g *group, socket StreamSocket, disconnected bool) {
	chromium.Check(p.handedOutSocketCount > 0, "no socket handed out by pool")
	p.handedOutSocketCount--
	chromium.Check(g.activeSocketCount > 0, "no active socket in group")
	g.activeSocketCount--
	p.updateExpandabilityAfterRelease()
	canReuseSocket := socket.IsConnectedAndIdle() && !disconnected && !p.closed
	if canReuseSocket {
		p.addIdleSocket(socket, g)
		p.onAvailableSocketSlot(g)
	} else {
		if g.isEmpty() && !p.closed {
			p.removeGroup(g)
		}
		if !disconnected {
			_ = socket.Close()
		}
	}
	p.checkForStalledSocketGroups()
}

func (p *Pool) checkForStalledSocketGroups() {
	for {
		topGroup := p.findTopStalledGroup()
		if topGroup == nil {
			return
		}
		if p.expandability() == capped {
			if p.idleSocketCount == 0 {
				return
			}
			p.closeOneIdleSocketExceptInGroup(nil)
		}
		p.onAvailableSocketSlot(topGroup)
	}
}

func (p *Pool) findTopStalledGroup() *group {
	var topGroup *group
	for _, currGroup := range p.groupMap {
		if currGroup.unboundRequests.Empty() {
			continue
		}
		if currGroup.canUseAdditionalSocketSlot(p.maxSocketsPerGroup) {
			hasHigherPriority := topGroup == nil || currGroup.topPendingPriority() > topGroup.topPendingPriority()
			if hasHigherPriority {
				topGroup = currGroup
			}
		}
	}
	return topGroup
}

// Only shutdown flushes this pool. No bound requests can outlive it
// and no later allocation needs a new group generation.
func (p *Pool) flushWithError(err error) {
	p.cancelAllConnectJobs()
	p.CloseIdleSockets()
	p.cancelAllRequestsWithError(err)
	p.resetExpandability()
}

func (p *Pool) removeConnectJob(job *ConnectJob, g *group) {
	chromium.Check(p.connectingSocketCount > 0, "no pending connect job in pool")
	p.connectingSocketCount--
	g.removeUnboundJob(job).Close()
}

func (p *Pool) onAvailableSocketSlot(g *group) {
	if g.isEmpty() {
		p.removeGroup(g)
	} else if !g.unboundRequests.Empty() {
		p.processPendingRequest(g)
	}
}

func (p *Pool) processPendingRequest(g *group) {
	nextRequest := g.getNextUnboundRequest()
	if g.idleSockets.Len() == 0 && !g.canUseAdditionalSocketSlot(p.maxSocketsPerGroup) {
		return
	}
	rv := p.requestSocketInternal(g.id, nextRequest)
	if rv != base.ERR_IO_PENDING {
		request := g.popNextUnboundRequest()
		if g.isEmpty() {
			p.removeGroup(g)
		}
		p.invokeUserCallbackLater(request.handle, rv)
	}
}

func (p *Pool) handOutSocket(socket StreamSocket, handle *ClientSocketHandle, g *group) {
	handle.Socket = socket
	handle.group = g
	p.handedOutSocketCount++
	g.activeSocketCount++
}

func (p *Pool) cancelAllConnectJobs() {
	for i := 0; i < len(p.groupMap); {
		g := p.groupMap[i]
		p.connectingSocketCount -= g.jobs.Len()
		g.removeAllUnboundJobs()
		if g.isEmpty() {
			i = p.removeGroupAt(i)
		} else {
			i++
		}
	}
}

func (p *Pool) cancelAllRequestsWithError(err error) {
	for i := 0; i < len(p.groupMap); {
		g := p.groupMap[i]
		for {
			request := g.popNextUnboundRequest()
			if request == nil {
				break
			}
			p.invokeUserCallbackLater(request.handle, err)
		}
		if g.isEmpty() {
			i = p.removeGroupAt(i)
		} else {
			i++
		}
	}
}

// Neither PreambleGetter nor NaiveConnection supplies a proxy auth
// callback, so no request can be bound to an individual connect job.
func (p *Pool) onConnectJobComplete(g *group, result error, job *ConnectJob) {
	request := g.popNextUnboundRequest()
	if request == nil {
		if result == nil {
			p.addIdleSocket(job.PassSocket(), g)
		}
		p.removeConnectJob(job, g)
		if result != nil {
			p.updateExpandabilityAfterRelease()
		}
		p.onAvailableSocketSlot(g)
		p.checkForStalledSocketGroups()
		return
	}
	if job.Socket() != nil {
		p.handOutSocket(job.PassSocket(), request.handle, g)
	}
	p.invokeUserCallbackLater(request.handle, result)
	p.removeConnectJob(job, g)
	if request.handle.Socket == nil {
		p.updateExpandabilityAfterRelease()
		p.onAvailableSocketSlot(g)
		p.checkForStalledSocketGroups()
	}
}

func (p *Pool) invokeUserCallbackLater(handle *ClientSocketHandle, rv error) {
	chromium.Check(p.pendingCallbackMap[handle] == nil, "socket handle already awaiting completion")
	pending := &callbackResultPair{handle: handle, result: rv}
	p.pendingCallbackMap[handle] = pending
	p.runner.PostTask(func() { p.invokeUserCallback(pending) })
}

// A canceled handle can be initialized again before its posted task runs.
// Match both the handle and the specific task that was posted.
func (p *Pool) invokeUserCallback(pending *callbackResultPair) {
	handle := pending.handle
	if p.pendingCallbackMap[handle] != pending {
		return
	}
	chromium.Check(!handle.initialized, "socket handle already initialized")
	result := pending.result
	delete(p.pendingCallbackMap, handle)
	handle.onIOComplete(result)
}
