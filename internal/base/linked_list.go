// Copyright 2009 The Chromium Authors
// Copyright 2020 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/containers/linked_list.{h,cc} in NaiveProxy v154.0.8037.49-5.

package base

// LinkNode is embedded in the object it links. Value points back to that
// object in place of the static_cast in LinkNode<T>::value().
type LinkNode[T any] struct {
	previous, next *LinkNode[T]
	Value          *T
}

func (n *LinkNode[T]) RemoveFromList() {
	n.previous.next = n.next
	n.next.previous = n.previous
	n.next = nil
	n.previous = nil
}

func (n *LinkNode[T]) InsertBefore(e *LinkNode[T]) {
	Check(n.previous == nil, "node is already linked")
	Check(n.next == nil, "node is already linked")
	n.next = e
	n.previous = e.previous
	e.previous.next = n
	e.previous = n
}

func (n *LinkNode[T]) Previous() *LinkNode[T] { return n.previous }
func (n *LinkNode[T]) Next() *LinkNode[T]     { return n.next }

// LinkedList owns its sentinel. Initialize in place and do not copy it.
type LinkedList[T any] struct {
	root LinkNode[T]
}

func (l *LinkedList[T]) Init() {
	l.root.previous, l.root.next = &l.root, &l.root
}

func (l *LinkedList[T]) Append(e *LinkNode[T]) { e.InsertBefore(&l.root) }
func (l *LinkedList[T]) Head() *LinkNode[T]    { return l.root.Next() }
func (l *LinkedList[T]) End() *LinkNode[T]     { return &l.root }
func (l *LinkedList[T]) Empty() bool           { return l.Head() == l.End() }
