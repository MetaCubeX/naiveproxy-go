// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/transport_client_socket_pool.cc in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"container/list"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// Group has neither preconnect jobs nor requests bound by interactive
// authentication. All jobs within a group can satisfy its first request.
type group struct {
	id                GroupID
	clientSocketPool  *Pool
	idleSockets       list.List // *idleSocket
	jobs              list.List // *ConnectJob
	unassignedJobs    list.List // *ConnectJob
	unboundRequests   base.PriorityQueue[*Request]
	activeSocketCount int
	backupJobTimer    chromium.OneShotTimer
}

func newGroup(id GroupID, clientSocketPool *Pool) *group {
	return &group{
		id:               id,
		clientSocketPool: clientSocketPool,
		unboundRequests:  base.NewPriorityQueue[*Request](uint32(base.NumPriorities)),
	}
}

func (g *group) onConnectJobComplete(result error, job *ConnectJob) {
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

func (g *group) topPendingPriority() base.RequestPriority {
	return g.unboundRequests.FirstMax().Value().priority
}

func (g *group) startBackupJobTimer() {
	if g.id.destination.Host == "preamble" {
		return
	}
	if g.backupJobTimerIsRunning() {
		return
	}
	g.backupJobTimer.Start(g.clientSocketPool.runner, maxConnectRetryInterval, g.onBackupJobTimerFired)
}

func (g *group) backupJobTimerIsRunning() bool {
	return g.backupJobTimer.IsRunning()
}

func (g *group) addJob(job *ConnectJob) {
	g.jobs.PushBack(job)
	g.tryToAssignUnassignedJob(g.jobs.Back().Value.(*ConnectJob))
}

func (g *group) removeUnboundJob(job *ConnectJob) *ConnectJob {
	it := findJob(&g.jobs, job)
	chromium.Check(it != nil, "connect job not in group")
	it2 := findJob(&g.unassignedJobs, job)
	if it2 != nil {
		g.unassignedJobs.Remove(it2)
	} else {
		requestWithJob := g.findUnboundRequestWithJob(job)
		requestWithJob.Value().releaseJob()
		g.tryToAssignJobToRequest(requestWithJob)
	}
	ownedJob := it.Value.(*ConnectJob)
	g.jobs.Remove(it)
	if g.jobs.Len() == 0 {
		g.backupJobTimer.Stop()
	}
	return ownedJob
}

func (g *group) onBackupJobTimerFired() {
	chromium.Check(g.jobs.Len() != 0, "backup timer fired without a pending connect job")
	job := g.jobs.Front().Value.(*ConnectJob)
	if job.HasEstablishedConnection() {
		return
	}
	p := g.clientSocketPool
	if p.expandability() == capped || !g.hasAvailableSocketSlot(p.maxSocketsPerGroup) || job.GetLoadState() == base.LoadStateResolvingHost {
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
	rv := backupJob.Connect()
	if rv != base.ERR_IO_PENDING {
		p.onConnectJobComplete(g, rv, backupJob)
	}
}

func (g *group) removeAllUnboundJobs() {
	if !g.unboundRequests.Empty() {
		for pointer := g.unboundRequests.FirstMax(); !pointer.IsNull() && pointer.Value().job != nil; pointer = g.unboundRequests.GetNextTowardsLastMin(pointer) {
			pointer.Value().releaseJob()
		}
	}
	g.unassignedJobs.Init()
	for it := g.jobs.Front(); it != nil; it = it.Next() {
		it.Value.(*ConnectJob).Close()
	}
	g.jobs.Init()
	g.backupJobTimer.Stop()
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
		g.backupJobTimer.Stop()
	}
	return request
}

func (g *group) findUnboundRequestWithJob(job *ConnectJob) base.PriorityQueuePointer[*Request] {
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

func (g *group) tryToAssignUnassignedJob(job *ConnectJob) {
	g.unassignedJobs.PushBack(job)
	firstRequestWithoutJob := g.getFirstRequestWithoutJob()
	if !firstRequestWithoutJob.IsNull() {
		last := g.unassignedJobs.Back()
		firstRequestWithoutJob.Value().assignJob(last.Value.(*ConnectJob))
		g.unassignedJobs.Remove(last)
	}
}

func (g *group) tryToAssignJobToRequest(requestPointer base.PriorityQueuePointer[*Request]) {
	if g.unassignedJobs.Len() != 0 {
		first := g.unassignedJobs.Front()
		requestPointer.Value().assignJob(first.Value.(*ConnectJob))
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
func findJob(jobs *list.List, job *ConnectJob) *list.Element {
	for it := jobs.Front(); it != nil; it = it.Next() {
		if it.Value == job {
			return it
		}
	}
	return nil
}
