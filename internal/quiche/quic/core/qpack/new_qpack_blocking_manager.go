// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/new_qpack_blocking_manager.{h,cc} in NaiveProxy v154.0.8037.49-5.

package qpack

import (
	"math"
	"sort"
)

type IndexSet struct{ minIndex, maxIndex uint64 }

func NewIndexSet() IndexSet { return IndexSet{minIndex: math.MaxUint64} }

func (s *IndexSet) Insert(index uint64) {
	if index > s.maxIndex {
		s.maxIndex = index
	}
	if index < s.minIndex {
		s.minIndex = index
	}
}

func (s IndexSet) Empty() bool { return s.minIndex > s.maxIndex }

func (s IndexSet) RequiredInsertCount() uint64 {
	if s.Empty() {
		return 0
	}
	return s.maxIndex + 1
}

type streamRecord struct {
	next, prev   *streamRecord
	headerBlocks []IndexSet
	inline       [2]IndexSet
}

func (record *streamRecord) maxRequiredInsertCount() uint64 {
	var result uint64
	for _, headerBlock := range record.headerBlocks {
		requiredInsertCount := headerBlock.RequiredInsertCount()
		if requiredInsertCount > result {
			result = requiredInsertCount
		}
	}
	return result
}

// blockedStreamList specializes quiche/common/quiche_intrusive_list.h for streamRecord.
// Its sentinel points into the list, so the list must not be copied.
type blockedStreamList struct {
	sentinel streamRecord
}

func (l *blockedStreamList) clear() {
	l.sentinel.next = &l.sentinel
	l.sentinel.prev = &l.sentinel
}

func (l *blockedStreamList) pushBack(record *streamRecord) {
	next := &l.sentinel
	record.next = next
	prev := next.prev
	record.prev = prev
	prev.next = record
	next.prev = record
}

func (*blockedStreamList) erase(record *streamRecord) *streamRecord {
	record.next.prev = record.prev
	record.prev.next = record.next
	next := record.next
	record.next = nil
	record.prev = nil
	return next
}

func (*blockedStreamList) isLinked(record *streamRecord) bool {
	return record.next != nil
}

// Keep the keys and counts of min_index_reference_counts_ in one ordered slice.
type minIndexReferenceCount struct {
	minIndex, count uint64
}

type BlockingManager struct {
	streamMap               map[uint64]*streamRecord
	blockedStreams          blockedStreamList
	numBlockedStreams       uint64
	minIndexReferenceCounts []minIndexReferenceCount
	knownReceivedCount      uint64
}

func NewQpackBlockingManager() *BlockingManager {
	b := new(BlockingManager)
	b.streamMap = make(map[uint64]*streamRecord)
	b.blockedStreams.clear()
	return b
}

func (b *BlockingManager) OnHeaderAcknowledgement(streamID uint64) bool {
	record := b.streamMap[streamID]
	if record == nil {
		return false
	}
	if len(record.headerBlocks) == 0 {
		return false
	}
	{
		ackedHeaderBlock := &record.headerBlocks[0]
		if b.knownReceivedCount < ackedHeaderBlock.RequiredInsertCount() {
			b.increaseKnownReceivedCount(ackedHeaderBlock.RequiredInsertCount())
		}
		b.decMinIndexReferenceCounts(ackedHeaderBlock.minIndex)
	}
	copy(record.headerBlocks, record.headerBlocks[1:])
	record.headerBlocks = record.headerBlocks[:len(record.headerBlocks)-1]

	ok := true
	if len(record.headerBlocks) == 0 {
		if b.blockedStreams.isLinked(record) {
			ok = false
			b.updateBlockedListForStream(record)
		}
		delete(b.streamMap, streamID)
	}
	return ok
}

func (b *BlockingManager) increaseKnownReceivedCount(newKnownReceivedCount uint64) {
	if newKnownReceivedCount <= b.knownReceivedCount {
		return
	}
	b.knownReceivedCount = newKnownReceivedCount
	for it := b.blockedStreams.sentinel.next; it != &b.blockedStreams.sentinel; {
		if it.maxRequiredInsertCount() > b.knownReceivedCount {
			it = it.next
			continue
		}
		it = b.blockedStreams.erase(it)
		b.numBlockedStreams--
	}
}

func (b *BlockingManager) OnStreamCancellation(streamID uint64) {
	record := b.streamMap[streamID]
	if record == nil {
		return
	}
	for _, headerBlock := range record.headerBlocks {
		b.decMinIndexReferenceCounts(headerBlock.minIndex)
	}
	record.headerBlocks = nil
	b.updateBlockedListForStream(record)
	delete(b.streamMap, streamID)
}

func (b *BlockingManager) OnInsertCountIncrement(increment uint64) bool {
	if increment > math.MaxUint64-b.knownReceivedCount {
		return false
	}
	b.increaseKnownReceivedCount(b.knownReceivedCount + increment)
	return true
}

func (b *BlockingManager) OnHeaderBlockSent(streamID uint64, indices IndexSet, requiredInsertCount uint64) {
	if indices.Empty() {
		return
	}
	b.incMinIndexReferenceCounts(indices.minIndex)
	record := b.streamMap[streamID]
	if record == nil {
		record = new(streamRecord)
		record.headerBlocks = record.inline[:0]
		b.streamMap[streamID] = record
	}
	record.headerBlocks = append(record.headerBlocks, indices)
	b.updateBlockedListForStream(record)
}

func (b *BlockingManager) updateBlockedListForStream(record *streamRecord) {
	if record.maxRequiredInsertCount() > b.knownReceivedCount {
		if !b.blockedStreams.isLinked(record) {
			b.blockedStreams.pushBack(record)
			b.numBlockedStreams++
		}
	} else {
		if b.blockedStreams.isLinked(record) {
			b.blockedStreams.erase(record)
			b.numBlockedStreams--
		}
	}
}

func (b *BlockingManager) StreamIsBlocked(streamID uint64) bool {
	record := b.streamMap[streamID]
	return record != nil && b.blockedStreams.isLinked(record)
}

func (b *BlockingManager) BlockingAllowedOnStream(streamID, maximumBlockedStreams uint64) bool {
	if b.numBlockedStreams < maximumBlockedStreams {
		return true
	}
	return b.StreamIsBlocked(streamID)
}

func (b *BlockingManager) SmallestBlockingIndex() uint64 {
	if len(b.minIndexReferenceCounts) == 0 {
		return math.MaxUint64
	}
	return b.minIndexReferenceCounts[0].minIndex
}

func (b *BlockingManager) KnownReceivedCount() uint64 { return b.knownReceivedCount }

func requiredInsertCountForIndices(indices IndexSet) uint64 { return indices.RequiredInsertCount() }

func (b *BlockingManager) incMinIndexReferenceCounts(minIndex uint64) {
	counts := b.minIndexReferenceCounts
	i := sort.Search(len(counts), func(i int) bool { return counts[i].minIndex >= minIndex })
	if i == len(counts) || counts[i].minIndex != minIndex {
		counts = append(counts, minIndexReferenceCount{})
		copy(counts[i+1:], counts[i:])
		counts[i] = minIndexReferenceCount{minIndex: minIndex}
		b.minIndexReferenceCounts = counts
	}
	counts[i].count++
}

func (b *BlockingManager) decMinIndexReferenceCounts(minIndex uint64) {
	counts := b.minIndexReferenceCounts
	i := sort.Search(len(counts), func(i int) bool { return counts[i].minIndex >= minIndex })
	if i == len(counts) || counts[i].minIndex != minIndex {
		return
	}
	if counts[i].count == 1 {
		b.minIndexReferenceCounts = append(counts[:i], counts[i+1:]...)
	} else {
		counts[i].count--
	}
}
