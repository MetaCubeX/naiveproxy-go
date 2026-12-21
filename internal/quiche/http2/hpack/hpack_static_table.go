// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/hpack_static_table.{h,cc}.

package hpack

import "github.com/metacubex/naiveproxy-go/internal/base"

const StaticTableSize = 61

type HpackStaticTable struct {
	staticEntries   []HpackEntry
	staticIndex     map[HpackLookupEntry]uint64
	staticNameIndex map[string]uint64
}

func (t *HpackStaticTable) Initialize(staticEntryTable []HpackStaticEntry) {
	base.Check(!t.IsInitialized(), "duplicate static table initialization")
	t.staticEntries = make([]HpackEntry, 0, len(staticEntryTable))
	for _, it := range staticEntryTable {
		name, value := it.Name, it.Value
		t.staticEntries = append(t.staticEntries, NewHpackEntry(name, value, 0))
	}
	t.staticIndex = make(map[HpackLookupEntry]uint64)
	t.staticNameIndex = make(map[string]uint64)
	var insertionCount uint64
	for _, entry := range t.staticEntries {
		key := HpackLookupEntry{entry.Name(), entry.Value()}
		_, exists := t.staticIndex[key]
		base.Check(!exists, "duplicate static entry")
		t.staticIndex[key] = insertionCount
		if _, exists := t.staticNameIndex[entry.Name()]; !exists {
			t.staticNameIndex[entry.Name()] = insertionCount
		}
		insertionCount++
	}
}

func (t *HpackStaticTable) IsInitialized() bool { return len(t.staticEntries) != 0 }

// The returned views are shared and must not be mutated.
func (t *HpackStaticTable) GetStaticEntries() []HpackEntry              { return t.staticEntries }
func (t *HpackStaticTable) GetStaticIndex() map[HpackLookupEntry]uint64 { return t.staticIndex }
func (t *HpackStaticTable) GetStaticNameIndex() map[string]uint64       { return t.staticNameIndex }
