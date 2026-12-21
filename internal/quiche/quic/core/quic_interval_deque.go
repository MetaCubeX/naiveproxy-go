// Copyright (c) 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_interval_deque.h in NaiveProxy v154.0.8037.49-5.

package core

import (
	"sort"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

// QuicIntervalDeque<BufferedSliceInlining>. Indices are relative to the
// circular deque's front. Only sequential advances move the search hint.
type quicIntervalDeque struct {
	container   common.QuicheCircularDeque[bufferedSliceInlining]
	cachedIndex int
	cacheValid  bool
}

type intervalDequeIterator struct {
	index int
	deque *quicIntervalDeque
}

func (it *intervalDequeIterator) advance() {
	d := it.deque
	containerSize := d.container.Size()
	if it.index >= containerSize {
		return
	}
	it.index++
	if d.cacheValid {
		cachedIndex := d.cachedIndex
		if it.index == containerSize {
			d.cacheValid = false
		} else {
			if cachedIndex < it.index {
				d.cachedIndex = it.index
			}
		}
	}
}

func (it intervalDequeIterator) value() *bufferedSliceInlining {
	return it.deque.container.At(it.index)
}

func (d *quicIntervalDeque) pushBack(item bufferedSliceInlining) {
	d.pushBackUniversal(item)
}

func (d *quicIntervalDeque) popFront() {
	if d.container.Size() == 0 {
		return
	}
	d.container.PopFront()
	if d.container.Size() == 0 {
		d.cacheValid = false
	}
	if d.cacheValid && d.cachedIndex > 0 {
		d.cachedIndex--
	}
}

func (d *quicIntervalDeque) dataBegin() intervalDequeIterator { return intervalDequeIterator{0, d} }
func (d *quicIntervalDeque) dataEnd() intervalDequeIterator {
	return intervalDequeIterator{d.container.Size(), d}
}

func (d *quicIntervalDeque) dataAt(intervalBegin uint64) intervalDequeIterator {
	if !d.cacheValid {
		return d.search(intervalBegin, 0, d.container.Size())
	}
	cachedIndex := d.cachedIndex
	cachedInterval := d.container.At(cachedIndex).interval()
	if cachedInterval.contains(intervalBegin) {
		return intervalDequeIterator{cachedIndex, d}
	}
	nextIndex := cachedIndex + 1
	if nextIndex < d.container.Size() && d.container.At(nextIndex).interval().contains(intervalBegin) {
		d.cachedIndex = nextIndex
		return intervalDequeIterator{nextIndex, d}
	}
	lookingBelow := intervalBegin < cachedInterval.lo
	lower, upper := cachedIndex+1, d.container.Size()
	if lookingBelow {
		lower, upper = 0, cachedIndex
	}
	ret := d.search(intervalBegin, lower, upper)
	if ret == d.dataEnd() {
		return ret
	}
	if !lookingBelow {
		d.cachedIndex = ret.index
	}
	return ret
}

func (d *quicIntervalDeque) size() int   { return d.container.Size() }
func (d *quicIntervalDeque) empty() bool { return d.container.Size() == 0 }

func (d *quicIntervalDeque) pushBackUniversal(item bufferedSliceInlining) {
	if item.interval().empty() {
		return
	}
	d.container.PushBack(item)
	if !d.cacheValid {
		d.cachedIndex = d.container.Size() - 1
		d.cacheValid = true
	}
}

func (d *quicIntervalDeque) search(intervalBegin uint64, beginIndex, endIndex int) intervalDequeIterator {
	res := beginIndex + sort.Search(endIndex-beginIndex, func(i int) bool {
		return d.container.At(beginIndex+i).interval().hi > intervalBegin
	})
	if res != endIndex && d.container.At(res).interval().contains(intervalBegin) {
		return intervalDequeIterator{res, d}
	}
	return d.dataEnd()
}
