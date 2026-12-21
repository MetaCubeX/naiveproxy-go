// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/transport_client_socket_pool.cc in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"container/list"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/base"
)

func (p *Pool) cleanupIdleSockets(force bool) {
	if p.idleSocketCount == 0 {
		return
	}
	now := base.TimeTicksNow()
	for i := 0; i < len(p.groupMap); {
		g := p.groupMap[i]
		p.cleanupIdleSocketsInGroup(force, g, now)
		if g.isEmpty() {
			i = p.removeGroupAt(i)
		} else {
			i++
		}
	}
}

func (p *Pool) cleanupIdleSocketsInGroup(force bool, g *group, now time.Time) {
	for it := g.idleSockets.Front(); it != nil; {
		s := it.Value.(*idleSocket)
		shouldCleanUp := force
		if now.Sub(s.startTime) >= p.usedIdleSocketTimeout {
			shouldCleanUp = true
		}
		if !s.isUsable() {
			shouldCleanUp = true
		}
		if shouldCleanUp {
			it = p.closeIdleSocket(g, it)
			p.updateExpandabilityAfterRelease()
		} else {
			it = it.Next()
		}
	}
}

func (p *Pool) addIdleSocket(socket StreamSocket, g *group) {
	if idle, ok := socket.(interface{ ObserveIdleTransport() }); ok {
		idle.ObserveIdleTransport()
	}
	g.idleSockets.PushBack(&idleSocket{socket: socket, startTime: base.TimeTicksNow()})
	p.idleSocketCount++
}

func (p *Pool) closeOneIdleSocketExceptInGroup(exceptionGroup *group) bool {
	for i, g := range p.groupMap {
		if g == exceptionGroup {
			continue
		}
		if g.idleSockets.Len() > 0 {
			p.closeIdleSocket(g, g.idleSockets.Front())
			if g.isEmpty() {
				p.removeGroupAt(i)
			}
			p.updateExpandabilityAfterRelease()
			return true
		}
	}
	return false
}

// list::erase returns the successor. The socket is closed outside the pool
// operation so transport callbacks cannot reenter a partly updated group.
func (p *Pool) closeIdleSocket(g *group, it *list.Element) *list.Element {
	next := it.Next()
	p.toClose = append(p.toClose, it.Value.(*idleSocket).socket)
	g.idleSockets.Remove(it)
	p.idleSocketCount--
	return next
}
