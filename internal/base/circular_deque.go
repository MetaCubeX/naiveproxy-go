// Copyright 2017 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/containers/circular_deque.h in NaiveProxy v154.0.8037.49-5.

package base

import "math"

const circularBufferInitialCapacity = 3

// CircularDeque leaves one slot empty to distinguish full from empty.
// The zero value is ready for use. Do not copy a deque after its first push.
type CircularDeque[T any] struct {
	buffer     []T
	begin, end int
}

// At and Front return values, so a caller cannot retain a slot across a move.
func (d *CircularDeque[T]) At(i int) T {
	Check(i >= 0 && i < d.Size(), "circular_deque: index out of range")
	rightSize := len(d.buffer) - d.begin
	if d.begin <= d.end || i < rightSize {
		return d.buffer[d.begin+i]
	}
	return d.buffer[i-rightSize]
}

func (d *CircularDeque[T]) Front() T {
	Check(!d.Empty(), "circular_deque: front of empty deque")
	return d.buffer[d.begin]
}

func (d *CircularDeque[T]) capacity() int {
	if len(d.buffer) == 0 {
		return 0
	}
	return len(d.buffer) - 1
}

func (d *CircularDeque[T]) Clear() {
	*d = CircularDeque[T]{}
}

func (d *CircularDeque[T]) Empty() bool { return d.begin == d.end }

func (d *CircularDeque[T]) Size() int {
	if d.begin <= d.end {
		return d.end - d.begin
	}
	return len(d.buffer) - d.begin + d.end
}

// Erase removes one entry. The successor, if any, now has the same
// logical index. Unlike PopFront, erase does not shrink the allocation.
func (d *CircularDeque[T]) Erase(pos int) {
	Check(pos >= 0 && pos < d.Size(), "circular_deque: index out of range")
	capacity := len(d.buffer)
	moveDest := (d.begin + pos) % capacity
	moveSrc := (moveDest + 1) % capacity
	var zero T
	if moveDest == d.begin {
		d.buffer[moveDest] = zero
		d.begin = moveSrc
		return
	}
	for moveSrc != d.end {
		d.buffer[moveDest] = d.buffer[moveSrc]
		moveDest = moveSrc
		moveSrc = (moveSrc + 1) % capacity
	}
	// Release the last reference even when no entries moved.
	d.buffer[moveDest] = zero
	d.end = moveDest
}

func (d *CircularDeque[T]) PushBack(value T) { d.emplaceBack(value) }

func (d *CircularDeque[T]) emplaceBack(value T) {
	d.expandCapacityIfNecessary(1)
	d.buffer[d.end] = value
	if d.end == len(d.buffer)-1 {
		d.end = 0
	} else {
		d.end++
	}
}

func (d *CircularDeque[T]) PopFront() {
	Check(!d.Empty(), "circular_deque: pop of empty deque")
	var zero T
	d.buffer[d.begin] = zero
	d.begin++
	if d.begin == len(d.buffer) {
		d.begin = 0
	}
	d.shrinkCapacityIfNecessary()
}

func moveBuffer[T any](fromBuf []T, fromBegin, fromEnd int, toBuf []T) (toBegin, toEnd int) {
	toBegin = 0
	if fromBegin < fromEnd {
		copy(toBuf, fromBuf[fromBegin:fromEnd])
		toEnd = fromEnd - fromBegin
	} else if fromBegin > fromEnd {
		rightSide := fromBuf[fromBegin:]
		copy(toBuf, rightSide)
		leftSide := fromBuf[:fromEnd]
		copy(toBuf[len(rightSide):], leftSide)
		toEnd = len(leftSide) + len(rightSide)
	} else {
		toEnd = 0
	}
	return toBegin, toEnd
}

func (d *CircularDeque[T]) setCapacityTo(newCapacity int) {
	newBuffer := make([]T, newCapacity+1)
	d.begin, d.end = moveBuffer(d.buffer, d.begin, d.end, newBuffer)
	d.buffer = newBuffer
}

func (d *CircularDeque[T]) expandCapacityIfNecessary(additionalElts int) {
	curSize := d.Size()
	curCapacity := d.capacity()
	Check(additionalElts <= math.MaxInt-curSize, "circular_deque: capacity overflow")
	minNewCapacity := curSize + additionalElts
	if curCapacity >= minNewCapacity {
		return
	}
	minNewCapacity = maxInt(minNewCapacity, circularBufferInitialCapacity)
	d.setCapacityTo(maxInt(minNewCapacity, curCapacity+curCapacity/4))
}

func (d *CircularDeque[T]) shrinkCapacityIfNecessary() {
	if d.capacity() <= circularBufferInitialCapacity {
		return
	}
	sz := d.Size()
	emptySpaces := d.capacity() - sz
	if emptySpaces < sz {
		return
	}
	newCapacity := maxInt(circularBufferInitialCapacity, sz+sz/4)
	if newCapacity < d.capacity() {
		d.setCapacityTo(newCapacity)
	}
}

func maxInt(a, b int) int {
	if a < b {
		return b
	}
	return a
}
