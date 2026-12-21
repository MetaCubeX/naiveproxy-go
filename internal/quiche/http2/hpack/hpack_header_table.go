// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/hpack_header_table.{h,cc}.

package hpack

import (
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/base"
)

const HpackEntryNotFound = 0

type HpackHeaderTable struct {
	staticEntries                                            []HpackEntry
	dynamicEntries                                           chunkedQueue
	staticIndex                                              map[HpackLookupEntry]uint64
	staticNameIndex                                          map[string]uint64
	dynamicIndex                                             map[HpackLookupEntry]*HpackEntry
	dynamicNameIndex                                         map[string]*HpackEntry
	settingsSizeBound, size, maxSize, dynamicTableInsertions uint64
}

func NewHpackHeaderTable() *HpackHeaderTable {
	return &HpackHeaderTable{
		staticEntries:     ObtainHpackStaticTable().GetStaticEntries(),
		staticIndex:       ObtainHpackStaticTable().GetStaticIndex(),
		staticNameIndex:   ObtainHpackStaticTable().GetStaticNameIndex(),
		dynamicIndex:      make(map[HpackLookupEntry]*HpackEntry),
		dynamicNameIndex:  make(map[string]*HpackEntry),
		settingsSizeBound: DefaultHeaderTableSizeSetting,
		maxSize:           DefaultHeaderTableSizeSetting,
	}
}

func (t *HpackHeaderTable) SettingsSizeBound() uint64 { return t.settingsSizeBound }
func (t *HpackHeaderTable) Size() uint64              { return t.size }
func (t *HpackHeaderTable) MaxSize() uint64           { return t.maxSize }

func (t *HpackHeaderTable) GetByName(name string) uint64 {
	if i, ok := t.staticNameIndex[name]; ok {
		return 1 + i
	}
	if entry, ok := t.dynamicNameIndex[name]; ok {
		return t.dynamicTableInsertions - entry.AddedIndex() + StaticTableSize
	}
	return HpackEntryNotFound
}

func (t *HpackHeaderTable) GetByNameAndValue(name, value string) uint64 {
	query := HpackLookupEntry{name, value}
	if i, ok := t.staticIndex[query]; ok {
		return 1 + i
	}
	if entry, ok := t.dynamicIndex[query]; ok {
		return t.dynamicTableInsertions - entry.AddedIndex() + StaticTableSize
	}
	return HpackEntryNotFound
}

func (t *HpackHeaderTable) SetMaxSize(maxSize uint64) {
	base.Check(maxSize <= t.settingsSizeBound, "HPACK limit exceeds SETTINGS")
	t.maxSize = maxSize
	if t.size > t.maxSize {
		t.evict(t.evictionCountToReclaim(t.size - t.maxSize))
		base.Check(t.size <= t.maxSize, "incomplete eviction")
	}
}

func (t *HpackHeaderTable) SetSettingsHeaderTableSize(settingsSize uint64) {
	t.settingsSizeBound = settingsSize
	t.SetMaxSize(t.settingsSizeBound)
}

func (t *HpackHeaderTable) EvictionSet(name, value string) (entryIterator, entryIterator) {
	evictionCount := t.evictionCountForEntry(name, value)
	begin := t.dynamicEntries.begin()
	end := begin
	for i := 0; i < evictionCount; i++ {
		end.incr()
	}
	return begin, end
}

func (t *HpackHeaderTable) evictionCountForEntry(name, value string) int {
	availableSize := t.maxSize - t.size
	entrySize := EntrySize(name, value)
	if entrySize <= availableSize {
		return 0
	}
	return t.evictionCountToReclaim(entrySize - availableSize)
}

func (t *HpackHeaderTable) evictionCountToReclaim(reclaimSize uint64) int {
	count := 0
	for it := t.dynamicEntries.begin(); it != t.dynamicEntries.end() && reclaimSize != 0; it.incr() {
		n := it.entry().Size()
		if reclaimSize < n {
			n = reclaimSize
		}
		reclaimSize -= n
		count++
	}
	return count
}

func (t *HpackHeaderTable) evict(count int) {
	for i := 0; i < count; i++ {
		base.Check(!t.dynamicEntries.empty(), "HPACK: eviction from empty dynamic table")
		entry := t.dynamicEntries.front()
		t.size -= entry.Size()
		query := HpackLookupEntry{entry.Name(), entry.Value()}
		// Duplicates index the newest entry. Evicting an older entry must not
		// remove the newer entry's name or name-value index.
		if e, ok := t.dynamicIndex[query]; ok && e == entry {
			delete(t.dynamicIndex, query)
		}
		if e, ok := t.dynamicNameIndex[entry.Name()]; ok && e == entry {
			delete(t.dynamicNameIndex, entry.Name())
		}
		t.dynamicEntries.popFront()
	}
	if t.dynamicEntries.empty() {
		for k := range t.dynamicIndex {
			delete(t.dynamicIndex, k)
		}
		for k := range t.dynamicNameIndex {
			delete(t.dynamicNameIndex, k)
		}
	}
}

func (t *HpackHeaderTable) TryAddEntry(name, value string) {
	t.evict(t.evictionCountForEntry(name, value))
	entrySize := EntrySize(name, value)
	if entrySize > t.maxSize-t.size {
		return
	}
	// A cookie crumb can be a short view of a large request field. Like
	// std::string(name) and std::string(value), retain only the entry bytes.
	entry := NewHpackEntry(strings.Clone(name), strings.Clone(value), t.dynamicTableInsertions)
	t.dynamicEntries.pushBack(entry)
	t.dynamicTableInsertions++
	t.size += entrySize

	newEntry := t.dynamicEntries.back()
	key := HpackLookupEntry{newEntry.Name(), newEntry.Value()}
	if _, ok := t.dynamicIndex[key]; ok {
		delete(t.dynamicIndex, key)
	}
	t.dynamicIndex[key] = newEntry
	if _, ok := t.dynamicNameIndex[newEntry.Name()]; ok {
		delete(t.dynamicNameIndex, newEntry.Name())
	}
	t.dynamicNameIndex[newEntry.Name()] = newEntry
}
