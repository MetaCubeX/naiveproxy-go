// Copyright (c) 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/common/quiche_circular_deque.h in NaiveProxy v154.0.8037.49-5.

package common

// QuicheCircularDeque<T, 3>. One extra slot distinguishes an empty
// deque from a full one. Element pointers may change after a push.
type QuicheCircularDeque[T any] struct {
	begin, end int
	data       []T
}

func (d *QuicheCircularDeque[T]) At(pos int) *T {
	index := d.begin + pos
	if index < len(d.data) {
		return &d.data[index]
	}
	return &d.data[index-len(d.data)]
}

func (d *QuicheCircularDeque[T]) Front() *T {
	return &d.data[d.begin]
}

func (d *QuicheCircularDeque[T]) Back() *T {
	if d.end == 0 {
		return &d.data[len(d.data)-1]
	}
	return &d.data[d.end-1]
}

func (d *QuicheCircularDeque[T]) Capacity() int {
	if len(d.data) == 0 {
		return 0
	}
	return len(d.data) - 1
}

func (d *QuicheCircularDeque[T]) Reserve(newCapacity int) {
	if newCapacity > d.Capacity() {
		d.relocate(newCapacity)
	}
}

func (d *QuicheCircularDeque[T]) Empty() bool { return d.begin == d.end }

func (d *QuicheCircularDeque[T]) Size() int {
	if d.begin <= d.end {
		return d.end - d.begin
	}
	return len(d.data) + d.end - d.begin
}

func (d *QuicheCircularDeque[T]) PushFront(value T) {
	d.emplaceFront(value)
}

func (d *QuicheCircularDeque[T]) emplaceFront(value T) *T {
	d.maybeExpandCapacity(1)
	d.begin = d.indexPrev(d.begin)
	d.data[d.begin] = value
	return d.Front()
}

func (d *QuicheCircularDeque[T]) PushBack(value T) {
	d.EmplaceBack(value)
}

func (d *QuicheCircularDeque[T]) EmplaceBack(value T) *T {
	d.maybeExpandCapacity(1)
	d.data[d.end] = value
	d.end = d.indexNext(d.end)
	return d.Back()
}

func (d *QuicheCircularDeque[T]) PopFront() {
	var empty T
	d.data[d.begin] = empty
	d.begin = d.indexNext(d.begin)
	// MaybeShrinkCapacity is empty in v154.
}

func (d *QuicheCircularDeque[T]) PopBack() {
	d.end = d.indexPrev(d.end)
	var empty T
	d.data[d.end] = empty
}

// Clear discards live entries but retains the buffer.
func (d *QuicheCircularDeque[T]) Clear() {
	d.destroyRange(d.begin, d.end)
	d.begin, d.end = 0, 0
}

func (d *QuicheCircularDeque[T]) maybeExpandCapacity(numAdditionalElements int) {
	const minCapacityIncrement = 3
	newSize := d.Size() + numAdditionalElements
	if d.Capacity() >= newSize {
		return
	}
	minAdditionalCapacity := d.Capacity() / 4
	if minAdditionalCapacity < minCapacityIncrement {
		minAdditionalCapacity = minCapacityIncrement
	}
	newCapacity := d.Capacity() + minAdditionalCapacity
	if newCapacity < newSize {
		newCapacity = newSize
	}
	d.relocate(newCapacity)
}

func (d *QuicheCircularDeque[T]) relocate(newCapacity int) {
	numElements := d.Size()
	newData := make([]T, newCapacity+1)
	// Moving a Go value transfers any slice and pointer fields intact.
	if d.begin < d.end {
		copy(newData, d.data[d.begin:d.end])
	} else if d.begin > d.end {
		numElementsBeforeWrap := len(d.data) - d.begin
		copy(newData, d.data[d.begin:])
		copy(newData[numElementsBeforeWrap:], d.data[:d.end])
	}
	d.data = newData
	d.begin = 0
	d.end = numElements
}

func (d *QuicheCircularDeque[T]) destroyRange(begin, end int) {
	if end >= begin {
		d.destroyUnwrappedRange(begin, end)
	} else {
		d.destroyUnwrappedRange(begin, len(d.data))
		d.destroyUnwrappedRange(0, end)
	}
}

func (d *QuicheCircularDeque[T]) destroyUnwrappedRange(begin, end int) {
	var zero T
	for ; begin != end; begin++ {
		d.data[begin] = zero
	}
}

func (d *QuicheCircularDeque[T]) indexPrev(index int) int {
	if index == 0 {
		return len(d.data) - 1
	}
	return index - 1
}

func (d *QuicheCircularDeque[T]) indexNext(index int) int {
	if index == len(d.data)-1 {
		return 0
	}
	return index + 1
}
