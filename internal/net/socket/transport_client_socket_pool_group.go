// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/transport_client_socket_pool.cc in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"container/list"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
)

// Group has neither preconnect jobs nor requests bound by interactive
// authentication. All jobs within a group can satisfy its first request.
type group struct {
	id                GroupID
	clientSocketPool  *Pool
	idleSockets       list.List // *idleSocket
	jobs              list.List // *poolConnectJob
	unassignedJobs    list.List // *poolConnectJob
	unboundRequests   base.PriorityQueue[*Request]
	activeSocketCount int
	backupJobTimer    *time.Timer
}

func newGroup(id GroupID, clientSocketPool *Pool) *group {
	return &group{
		id:               id,
		clientSocketPool: clientSocketPool,
		unboundRequests:  base.NewPriorityQueue[*Request](uint32(spdy.MaximumPriority + 1)),
	}
}

func (g *group) onConnectJobComplete(result error, job *poolConnectJob) {
	g.clientSocketPool.onConnectJobComplete(g, result, job)
}

func (g *group) isEmpty() bool {
	return g.activeSocketCount == 0 && g.idleSockets.Len() == 0 && g.jobs.Len() == 0 && g.unboundRequests.Empty()
}

func (g *group) hasAvailableSocketSlot(maxSocketsPerGroup int) bool {
	return g.numActiveSocketSlots() < maxSocketsPerGroup
}

func (g *group) numActiveSocketSlots() int {
	return g.activeSocketCount + g.jobs.Len() + g.idleSockets.Len()
}

func (g *group) canUseAdditionalSocketSlot(maxSocketsPerGroup int) bool {
	return g.hasAvailableSocketSlot(maxSocketsPerGroup) && g.unboundRequests.Size() > g.jobs.Len()
}

func (g *group) topPendingPriority() spdy.Priority {
	return g.unboundRequests.FirstMax().Value().priority
}

func (g *group) startBackupJobTimer() {
	if g.id.destination.Host == "preamble" {
		return
	}
	if g.backupJobTimerIsRunning() {
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(maxConnectRetryInterval, func() {
		p := g.clientSocketPool
		p.mu.Lock()
		if g.backupJobTimer == timer {
			g.backupJobTimer = nil
			g.onBackupJobTimerFired()
		}
		p.mu.Unlock()
	})
	g.backupJobTimer = timer
}

func (g *group) backupJobTimerIsRunning() bool {
	return g.backupJobTimer != nil
}

func (g *group) stopBackupJobTimer() {
	if g.backupJobTimer != nil {
		g.backupJobTimer.Stop()
		g.backupJobTimer = nil
	}
}

func (g *group) addJob(job *poolConnectJob) {
	g.jobs.PushBack(job)
	g.tryToAssignUnassignedJob(g.jobs.Back().Value.(*poolConnectJob))
}

func (g *group) removeUnboundJob(job *poolConnectJob) *poolConnectJob {
	it := findJob(&g.jobs, job)
	if it == nil {
		panic("connect job not in group")
	}
	it2 := findJob(&g.unassignedJobs, job)
	if it2 != nil {
		g.unassignedJobs.Remove(it2)
	} else {
		requestWithJob := g.findUnboundRequestWithJob(job)
		requestWithJob.Value().releaseJob()
		g.tryToAssignJobToRequest(requestWithJob)
	}
	ownedJob := it.Value.(*poolConnectJob)
	g.jobs.Remove(it)
	if g.jobs.Len() == 0 {
		g.stopBackupJobTimer()
	}
	return ownedJob
}

func (g *group) onBackupJobTimerFired() {
	if g.jobs.Len() == 0 {
		panic("backup timer fired without a pending connect job")
	}
	state, established := g.jobs.Front().Value.(*poolConnectJob).state.snapshot()
	if established {
		return
	}
	p := g.clientSocketPool
	if p.expandability() == capped || !g.hasAvailableSocketSlot(p.maxSocketsPerGroup) || state == base.LoadStateResolvingHost {
		g.startBackupJobTimer()
		return
	}
	if g.unboundRequests.Empty() {
		return
	}
	request := g.unboundRequests.FirstMax().Value()
	backupJob := p.createConnectJob(request, g)
	g.addJob(backupJob)
	p.connectingSocketCount++
	backupJob.connect()
}

func (g *group) removeAllUnboundJobs() {
	if !g.unboundRequests.Empty() {
		for pointer := g.unboundRequests.FirstMax(); !pointer.IsNull() && pointer.Value().job != nil; pointer = g.unboundRequests.GetNextTowardsLastMin(pointer) {
			pointer.Value().releaseJob()
		}
	}
	g.unassignedJobs.Init()
	for it := g.jobs.Front(); it != nil; it = it.Next() {
		job := it.Value.(*poolConnectJob)
		job.delegate = nil
		job.cancel()
	}
	g.jobs.Init()
	g.stopBackupJobTimer()
}

func (g *group) insertUnboundRequest(request *Request) {
	priority := uint32(request.priority)
	var newPosition base.PriorityQueuePointer[*Request]
	if !request.respectLimits {
		newPosition = g.unboundRequests.InsertAtFront(request, priority)
	} else {
		newPosition = g.unboundRequests.Insert(request, priority)
	}
	g.tryToAssignJobToRequest(newPosition)
}

func (g *group) getNextUnboundRequest() *Request {
	if g.unboundRequests.Empty() {
		return nil
	}
	return g.unboundRequests.FirstMax().Value()
}

func (g *group) popNextUnboundRequest() *Request {
	if g.unboundRequests.Empty() {
		return nil
	}
	return g.removeUnboundRequest(g.unboundRequests.FirstMax())
}

func (g *group) findAndRemoveUnboundRequest(handle *ClientSocketHandle) *Request {
	for pointer := g.unboundRequests.FirstMax(); !pointer.IsNull(); pointer = g.unboundRequests.GetNextTowardsLastMin(pointer) {
		if pointer.Value().handle == handle {
			return g.removeUnboundRequest(pointer)
		}
	}
	return nil
}

func (g *group) removeUnboundRequest(pointer base.PriorityQueuePointer[*Request]) *Request {
	request := g.unboundRequests.Erase(pointer)
	if request.job != nil {
		g.tryToAssignUnassignedJob(request.releaseJob())
	}
	if g.unboundRequests.Empty() {
		g.stopBackupJobTimer()
	}
	return request
}

func (g *group) findUnboundRequestWithJob(job *poolConnectJob) base.PriorityQueuePointer[*Request] {
	for pointer := g.unboundRequests.FirstMax(); !pointer.IsNull() && pointer.Value().job != nil; pointer = g.unboundRequests.GetNextTowardsLastMin(pointer) {
		if pointer.Value().job == job {
			return pointer
		}
	}
	return base.PriorityQueuePointer[*Request]{}
}

func (g *group) getFirstRequestWithoutJob() base.PriorityQueuePointer[*Request] {
	pointer := g.unboundRequests.FirstMax()
	for !pointer.IsNull() && pointer.Value().job != nil {
		pointer = g.unboundRequests.GetNextTowardsLastMin(pointer)
	}
	return pointer
}

func (g *group) tryToAssignUnassignedJob(job *poolConnectJob) {
	g.unassignedJobs.PushBack(job)
	firstRequestWithoutJob := g.getFirstRequestWithoutJob()
	if !firstRequestWithoutJob.IsNull() {
		last := g.unassignedJobs.Back()
		firstRequestWithoutJob.Value().assignJob(last.Value.(*poolConnectJob))
		g.unassignedJobs.Remove(last)
	}
}

func (g *group) tryToAssignJobToRequest(requestPointer base.PriorityQueuePointer[*Request]) {
	if g.unassignedJobs.Len() != 0 {
		first := g.unassignedJobs.Front()
		requestPointer.Value().assignJob(first.Value.(*poolConnectJob))
		g.unassignedJobs.Remove(first)
		return
	}
	nextRequest := g.unboundRequests.GetNextTowardsLastMin(requestPointer)
	if nextRequest.IsNull() || nextRequest.Value().job == nil {
		return
	}
	cur := nextRequest
	next := g.unboundRequests.GetNextTowardsLastMin(cur)
	for !next.IsNull() && next.Value().job != nil {
		cur = next
		next = g.unboundRequests.GetNextTowardsLastMin(next)
	}
	g.transferJobBetweenRequests(cur.Value(), requestPointer.Value())
}

func (g *group) transferJobBetweenRequests(source, dest *Request) {
	dest.assignJob(source.releaseJob())
}

// std::ranges::find on the owning and unassigned job lists.
func findJob(jobs *list.List, job *poolConnectJob) *list.Element {
	for it := jobs.Front(); it != nil; it = it.Next() {
		if it.Value == job {
			return it
		}
	}
	return nil
}
