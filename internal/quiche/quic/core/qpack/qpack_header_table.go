// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_header_table.{h,cc} in NaiveProxy v154.0.8037.49-5.

package qpack

import (
	"sort"
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/hpack"
)

type QpackEntry = hpack.HpackEntry
type QpackLookupEntry = hpack.HpackLookupEntry

const QpackEntrySizeOverhead = hpack.HpackEntrySizeOverhead

// The encoder keeps stable entry pointers for both indexes. Decoder
// entries live in the deque and are looked up by index.
type QpackHeaderTableBase[T interface{ Size() uint64 }] struct {
	dynamicEntries                                                      common.QuicheCircularDeque[T]
	dynamicTableSize, dynamicTableCapacity, maximumDynamicTableCapacity uint64
	maxEntries, droppedEntryCount                                       uint64
	dynamicTableEntryReferenced                                         bool
	evictEntry                                                          func()
}

func (t *QpackHeaderTableBase[T]) EntryFitsDynamicTableCapacity(name, value string) bool {
	return hpack.EntrySize(name, value) <= t.dynamicTableCapacity
}

func newEncoderEntry(name, value string) *QpackEntry {
	entry := hpack.NewHpackEntry(name, value, 0)
	return &entry
}

func newDecoderEntry(name, value string) QpackEntry {
	return hpack.NewHpackEntry(name, value, 0)
}

func (t *QpackHeaderTableBase[T]) insertEntry(name, value string, newEntry func(string, string) T) uint64 {
	index := t.droppedEntryCount + uint64(t.dynamicEntries.Size())
	// The table owns both strings, even if a header only covers part of a value.
	entry := newEntry(strings.Clone(name), strings.Clone(value))
	entrySize := entry.Size()
	t.evictDownToCapacity(t.dynamicTableCapacity - entrySize)
	t.dynamicTableSize += entrySize
	t.dynamicEntries.PushBack(entry)
	return index
}

func (t *QpackHeaderTableBase[T]) SetDynamicTableCapacity(capacity uint64) bool {
	if capacity > t.maximumDynamicTableCapacity {
		return false
	}
	t.dynamicTableCapacity = capacity
	t.evictDownToCapacity(capacity)
	return true
}

func (t *QpackHeaderTableBase[T]) SetMaximumDynamicTableCapacity(maximumDynamicTableCapacity uint64) bool {
	if t.maximumDynamicTableCapacity == 0 {
		t.maximumDynamicTableCapacity = maximumDynamicTableCapacity
		t.maxEntries = maximumDynamicTableCapacity / 32
		return true
	}
	return maximumDynamicTableCapacity == t.maximumDynamicTableCapacity
}

func (t *QpackHeaderTableBase[T]) setDynamicTableEntryReferenced() {
	t.dynamicTableEntryReferenced = true
}

func (t *QpackHeaderTableBase[T]) removeEntryFromEnd() {
	entrySize := (*t.dynamicEntries.Front()).Size()
	t.dynamicTableSize -= entrySize
	t.dynamicEntries.PopFront()
	t.droppedEntryCount++
}

func (t *QpackHeaderTableBase[T]) evictDownToCapacity(capacity uint64) {
	for t.dynamicTableSize > capacity {
		t.evictEntry()
	}
}

func (t *QpackHeaderTableBase[T]) DynamicTableSize() uint64     { return t.dynamicTableSize }
func (t *QpackHeaderTableBase[T]) DynamicTableCapacity() uint64 { return t.dynamicTableCapacity }

func (t *QpackHeaderTableBase[T]) MaximumDynamicTableCapacity() uint64 {
	return t.maximumDynamicTableCapacity
}

func (t *QpackHeaderTableBase[T]) MaxEntries() uint64 { return t.maxEntries }

func (t *QpackHeaderTableBase[T]) InsertedEntryCount() uint64 {
	return uint64(t.dynamicEntries.Size()) + t.droppedEntryCount
}

func (t *QpackHeaderTableBase[T]) DroppedEntryCount() uint64 { return t.droppedEntryCount }

func (t *QpackHeaderTableBase[T]) DynamicTableEntryReferenced() bool {
	return t.dynamicTableEntryReferenced
}

type MatchType int32

const (
	NameAndValue MatchType = iota
	Name
	NoMatch
)

type MatchResult struct {
	MatchType MatchType
	IsStatic  bool
	Index     uint64
}

type QpackEncoderHeaderTable struct {
	QpackHeaderTableBase[*QpackEntry]
	staticIndex      map[QpackLookupEntry]uint64
	staticNameIndex  map[string]uint64
	dynamicIndex     map[QpackLookupEntry]uint64
	dynamicNameIndex map[string]uint64
}

func NewQpackEncoderHeaderTable() *QpackEncoderHeaderTable {
	t := &QpackEncoderHeaderTable{
		staticIndex:      ObtainQpackStaticTable().GetStaticIndex(),
		staticNameIndex:  ObtainQpackStaticTable().GetStaticNameIndex(),
		dynamicIndex:     make(map[QpackLookupEntry]uint64),
		dynamicNameIndex: make(map[string]uint64),
	}
	t.evictEntry = t.removeEntryFromEnd
	return t
}

func (t *QpackEncoderHeaderTable) InsertEntry(name, value string) uint64 {
	index := t.insertEntry(name, value, newEncoderEntry)
	entry := *t.dynamicEntries.Back()
	name = entry.Name()
	value = entry.Value()
	// Replace the map keys as well as the indices when a duplicate is inserted.
	key := QpackLookupEntry{Name: name, Value: value}
	if _, found := t.dynamicIndex[key]; found {
		delete(t.dynamicIndex, key)
	}
	t.dynamicIndex[key] = index
	if _, found := t.dynamicNameIndex[name]; found {
		delete(t.dynamicNameIndex, name)
	}
	t.dynamicNameIndex[name] = index
	return index
}

func (t *QpackEncoderHeaderTable) FindHeaderField(name, value string) MatchResult {
	query := QpackLookupEntry{Name: name, Value: value}
	if index, ok := t.staticIndex[query]; ok {
		return MatchResult{NameAndValue, true, index}
	}
	if index, ok := t.dynamicIndex[query]; ok {
		return MatchResult{NameAndValue, false, index}
	}
	return t.FindHeaderName(name)
}

func (t *QpackEncoderHeaderTable) FindHeaderName(name string) MatchResult {
	if nameIndexIt, ok := t.staticNameIndex[name]; ok {
		return MatchResult{MatchType: Name, IsStatic: true, Index: nameIndexIt}
	}
	if nameIndexIt, ok := t.dynamicNameIndex[name]; ok {
		return MatchResult{MatchType: Name, IsStatic: false, Index: nameIndexIt}
	}
	return MatchResult{NoMatch, false, 0}
}

func (t *QpackEncoderHeaderTable) MaxInsertSizeWithoutEvictingGivenEntry(index uint64) uint64 {
	if index > t.InsertedEntryCount() {
		return t.DynamicTableCapacity()
	}
	maxInsertSize := t.DynamicTableCapacity() - t.DynamicTableSize()
	entryIndex := t.DroppedEntryCount()
	for i := 0; i < t.dynamicEntries.Size(); i++ {
		entry := *t.dynamicEntries.At(i)
		if entryIndex >= index {
			break
		}
		entryIndex++
		maxInsertSize += entry.Size()
	}
	return maxInsertSize
}

func (t *QpackEncoderHeaderTable) DrainingIndex(drainingFraction float32) uint64 {
	requiredSpace := uint64(drainingFraction * float32(t.DynamicTableCapacity()))
	spaceAboveDrainingIndex := t.DynamicTableCapacity() - t.DynamicTableSize()
	if t.dynamicEntries.Empty() || spaceAboveDrainingIndex >= requiredSpace {
		return t.DroppedEntryCount()
	}
	it := 0
	entryIndex := t.DroppedEntryCount()
	for spaceAboveDrainingIndex < requiredSpace {
		spaceAboveDrainingIndex += (*t.dynamicEntries.At(it)).Size()
		it++
		entryIndex++
		if it == t.dynamicEntries.Size() {
			return t.InsertedEntryCount()
		}
	}
	return entryIndex
}

func (t *QpackEncoderHeaderTable) removeEntryFromEnd() {
	entry := *t.dynamicEntries.Front()
	index := t.DroppedEntryCount()
	query := QpackLookupEntry{Name: entry.Name(), Value: entry.Value()}
	if n, ok := t.dynamicIndex[query]; ok && n == index {
		delete(t.dynamicIndex, query)
	}
	if n, ok := t.dynamicNameIndex[entry.Name()]; ok && n == index {
		delete(t.dynamicNameIndex, entry.Name())
	}
	t.QpackHeaderTableBase.removeEntryFromEnd()
}

type Observer interface {
	OnInsertCountReachedThreshold()
	Cancel()
}

type registeredObserver struct {
	requiredInsertCount uint64
	observer            Observer
}

type QpackDecoderHeaderTable struct {
	QpackHeaderTableBase[QpackEntry]
	staticEntries []QpackEntry
	observers     []registeredObserver
}

func NewQpackDecoderHeaderTable() *QpackDecoderHeaderTable {
	t := &QpackDecoderHeaderTable{staticEntries: ObtainQpackStaticTable().GetStaticEntries()}
	t.evictEntry = t.removeEntryFromEnd
	return t
}

func (t *QpackDecoderHeaderTable) Close() {
	for _, entry := range t.observers {
		entry.observer.Cancel()
	}
	t.observers = nil
}

func (t *QpackDecoderHeaderTable) InsertEntry(name, value string) uint64 {
	index := t.insertEntry(name, value, newDecoderEntry)
	for len(t.observers) > 0 {
		if t.observers[0].requiredInsertCount > t.InsertedEntryCount() {
			break
		}
		observer := t.observers[0].observer
		t.observers[0] = registeredObserver{}
		t.observers = t.observers[1:]
		observer.OnInsertCountReachedThreshold()
	}
	return index
}

func (t *QpackDecoderHeaderTable) LookupEntry(isStatic bool, index uint64) *QpackEntry {
	if isStatic {
		if index >= uint64(len(t.staticEntries)) {
			return nil
		}
		return &t.staticEntries[index]
	}
	if index < t.DroppedEntryCount() {
		return nil
	}
	index -= t.DroppedEntryCount()
	if index >= uint64(t.dynamicEntries.Size()) {
		return nil
	}
	return t.dynamicEntries.At(int(index))
}

func (t *QpackDecoderHeaderTable) RegisterObserver(requiredInsertCount uint64, observer Observer) {
	i := sort.Search(len(t.observers), func(i int) bool { return t.observers[i].requiredInsertCount > requiredInsertCount })
	t.observers = append(t.observers, registeredObserver{})
	copy(t.observers[i+1:], t.observers[i:])
	t.observers[i] = registeredObserver{requiredInsertCount, observer}
}

func (t *QpackDecoderHeaderTable) UnregisterObserver(requiredInsertCount uint64, observer Observer) {
	i := sort.Search(len(t.observers), func(i int) bool { return t.observers[i].requiredInsertCount >= requiredInsertCount })
	for i < len(t.observers) && t.observers[i].requiredInsertCount == requiredInsertCount {
		if t.observers[i].observer == observer {
			copy(t.observers[i:], t.observers[i+1:])
			t.observers[len(t.observers)-1] = registeredObserver{}
			t.observers = t.observers[:len(t.observers)-1]
			return
		}
		i++
	}
	panic("QPACK observer not registered")
}
