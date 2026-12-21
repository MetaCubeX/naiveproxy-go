// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/http2_priority_dependencies.{h,cc} in NaiveProxy v154.0.8037.49-5.

package spdy

import (
	"container/list"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2"
)

const (
	v3HighestPriority = 0
	v3LowestPriority  = 7
)

type PriorityDependencies struct {
	idPriorityLists [v3LowestPriority + 1]list.List
	entryByStreamID map[uint32]*list.Element
}

type dependency struct {
	id       uint32
	priority uint8
}

type DependencyUpdate struct {
	ID             uint32
	ParentStreamID uint32
	Weight         int
	Exclusive      bool
}

func (d *PriorityDependencies) OnStreamCreation(id uint32, priority uint8, parentStreamID *uint32, weight *int, exclusive *bool) {
	if d.entryByStreamID[id] != nil {
		return
	}
	*parentStreamID = 0
	*exclusive = true
	*weight = http2.Spdy3PriorityToHTTP2Weight(priority)
	if parent, ok := d.priorityLowerBound(priority); ok {
		*parentStreamID = parent.id
	}
	it := d.idPriorityLists[priority].PushBack(dependency{id, priority})
	if d.entryByStreamID == nil {
		d.entryByStreamID = make(map[uint32]*list.Element)
	}
	d.entryByStreamID[id] = it
}

func (d *PriorityDependencies) priorityLowerBound(priority uint8) (dependency, bool) {
	for i := int(priority); i >= v3HighestPriority; i-- {
		if bound := d.idPriorityLists[i].Back(); bound != nil {
			return bound.Value.(dependency), true
		}
	}
	return dependency{}, false
}

func (d *PriorityDependencies) parentOfStream(id uint32) (dependency, bool) {
	entry := d.entryByStreamID[id]
	base.Check(entry != nil, "SPDY: unknown stream in dependency list")
	priority := entry.Value.(dependency).priority
	if entry != d.idPriorityLists[priority].Front() {
		return entry.Prev().Value.(dependency), true
	}
	if priority == v3HighestPriority {
		return dependency{}, false
	}
	return d.priorityLowerBound(priority - 1)
}

func (d *PriorityDependencies) childOfStream(id uint32) (dependency, bool) {
	entry := d.entryByStreamID[id]
	base.Check(entry != nil, "SPDY: unknown stream in dependency list")
	priority := entry.Value.(dependency).priority
	if child := entry.Next(); child != nil {
		return child.Value.(dependency), true
	}
	for i := int(priority) + 1; i <= v3LowestPriority; i++ {
		if child := d.idPriorityLists[i].Front(); child != nil {
			return child.Value.(dependency), true
		}
	}
	return dependency{}, false
}

func (d *PriorityDependencies) OnStreamUpdate(id uint32, newPriority uint8) []DependencyUpdate {
	result := make([]DependencyUpdate, 0, 2)
	currEntry := d.entryByStreamID[id]
	if currEntry == nil {
		return result
	}
	oldPriority := currEntry.Value.(dependency).priority
	if oldPriority == newPriority {
		return result
	}

	oldParent, oldHasParent := d.parentOfStream(id)
	newParent, newHasParent := d.priorityLowerBound(newPriority)
	if newHasParent && newParent.id == id {
		newHasParent = oldHasParent
		newParent = oldParent
	}
	if oldHasParent != newHasParent || (oldHasParent && oldParent.id != newParent.id) {
		if oldChild, ok := d.childOfStream(id); ok {
			weight := http2.Spdy3PriorityToHTTP2Weight(oldChild.priority)
			if oldHasParent {
				result = append(result, DependencyUpdate{oldChild.id, oldParent.id, weight, true})
			} else {
				result = append(result, DependencyUpdate{oldChild.id, 0, weight, true})
			}
		}
		weight := http2.Spdy3PriorityToHTTP2Weight(newPriority)
		if newHasParent {
			result = append(result, DependencyUpdate{id, newParent.id, weight, true})
		} else {
			result = append(result, DependencyUpdate{id, 0, weight, true})
		}
	}

	old := d.entryByStreamID[id]
	d.idPriorityLists[old.Value.(dependency).priority].Remove(old)
	it := d.idPriorityLists[newPriority].PushBack(dependency{id, newPriority})
	d.entryByStreamID[id] = it
	return result
}

func (d *PriorityDependencies) OnStreamDestruction(id uint32) {
	it := d.entryByStreamID[id]
	if it == nil {
		return
	}
	d.idPriorityLists[it.Value.(dependency).priority].Remove(it)
	delete(d.entryByStreamID, id)
}
