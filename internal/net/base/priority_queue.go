// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/priority_queue.h in NaiveProxy v154.0.8037.49-5.

package base

import (
	"container/list"

	"github.com/metacubex/naiveproxy-go/internal/base"
)

// PriorityQueue orders values by priority and then FIFO, with one list
// per priority. A pointer remains valid until its element is erased.
type PriorityQueue[T any] struct {
	lists []list.List
	size  int
}

// PriorityQueuePointer stores the insertion priority separately from the
// value. The zero value is a null pointer.
type PriorityQueuePointer[T any] struct {
	priority uint32
	iterator *list.Element
}

func (p PriorityQueuePointer[T]) IsNull() bool { return p.iterator == nil }

func (p PriorityQueuePointer[T]) Value() T {
	value, _ := p.iterator.Value.(T) // A nil interface has no dynamic type.
	return value
}

func NewPriorityQueue[T any](numPriorities uint32) PriorityQueue[T] {
	return PriorityQueue[T]{lists: make([]list.List, numPriorities)}
}

func (q *PriorityQueue[T]) Insert(value T, priority uint32) PriorityQueuePointer[T] {
	q.size++
	l := &q.lists[priority]
	return PriorityQueuePointer[T]{priority, l.PushBack(value)}
}

func (q *PriorityQueue[T]) InsertAtFront(value T, priority uint32) PriorityQueuePointer[T] {
	q.size++
	l := &q.lists[priority]
	return PriorityQueuePointer[T]{priority, l.PushFront(value)}
}

func (q *PriorityQueue[T]) Erase(pointer PriorityQueuePointer[T]) T {
	erased := pointer.Value()
	q.size--
	q.lists[pointer.priority].Remove(pointer.iterator)
	return erased
}

func (q *PriorityQueue[T]) FirstMax() PriorityQueuePointer[T] {
	for i := len(q.lists); i > 0; i-- {
		index := i - 1
		l := &q.lists[index]
		if l.Len() != 0 {
			return PriorityQueuePointer[T]{uint32(index), l.Front()}
		}
	}
	return PriorityQueuePointer[T]{}
}

func (q *PriorityQueue[T]) GetNextTowardsLastMin(pointer PriorityQueuePointer[T]) PriorityQueuePointer[T] {
	it := pointer.iterator
	priority := pointer.priority
	base.Check(it != nil, "null priority queue iterator")
	it = it.Next()
	for it == nil {
		if priority == 0 {
			return PriorityQueuePointer[T]{}
		}
		priority--
		it = q.lists[priority].Front()
	}
	return PriorityQueuePointer[T]{priority, it}
}

func (q *PriorityQueue[T]) Empty() bool { return q.size == 0 }

func (q *PriorityQueue[T]) Size() int { return q.size }
