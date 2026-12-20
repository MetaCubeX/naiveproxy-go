// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/decoder/hpack_decoder_tables.{h,cc} in NaiveProxy v154.0.8037.49-5.

package hpack

import (
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

type HpackDecoderDynamicTable struct {
	table                  common.QuicheCircularDeque[HpackEntry]
	sizeLimit, currentSize uint64
}

func (t *HpackDecoderDynamicTable) DynamicTableSizeUpdate(limit uint64) {
	t.ensureSizeNoMoreThan(limit)
	t.sizeLimit = limit
}

func (t *HpackDecoderDynamicTable) Insert(name, value string) {
	entry := NewHpackEntry(name, value, 0)
	entrySize := entry.Size()
	if entrySize > t.sizeLimit {
		t.table.Clear()
		t.currentSize = 0
		return
	}
	insertLimit := t.sizeLimit - entrySize
	t.ensureSizeNoMoreThan(insertLimit)
	t.table.PushFront(entry)
	t.currentSize += entrySize
}

func (t *HpackDecoderDynamicTable) Lookup(index uint64) *HpackEntry {
	if index < uint64(t.table.Size()) {
		return t.table.At(int(index))
	}
	return nil
}

func (t *HpackDecoderDynamicTable) ensureSizeNoMoreThan(limit uint64) {
	for t.currentSize > limit {
		t.removeLastEntry()
	}
}

func (t *HpackDecoderDynamicTable) removeLastEntry() {
	if !t.table.Empty() {
		t.currentSize -= t.table.Back().Size()
		t.table.PopBack()
	}
}

type HpackDecoderTables struct {
	staticEntries []HpackEntry
	dynamicTable  HpackDecoderDynamicTable
}

func newHpackDecoderTables() HpackDecoderTables {
	return HpackDecoderTables{
		staticEntries: ObtainHpackStaticTable().GetStaticEntries(),
		dynamicTable:  HpackDecoderDynamicTable{sizeLimit: decoder.DefaultHeaderTableSize},
	}
}

func (t *HpackDecoderTables) dynamicTableSizeUpdate(sizeLimit uint64) {
	t.dynamicTable.DynamicTableSizeUpdate(sizeLimit)
}

func (t *HpackDecoderTables) insert(name, value string) {
	t.dynamicTable.Insert(name, value)
}

func (t *HpackDecoderTables) Lookup(index uint64) *HpackEntry {
	if index == 0 {
		return nil
	}
	if index < firstDynamicTableIndex {
		return &t.staticEntries[index-1]
	}
	return t.dynamicTable.Lookup(index - firstDynamicTableIndex)
}

func (t *HpackDecoderTables) headerTableSizeLimit() uint64   { return t.dynamicTable.sizeLimit }
func (t *HpackDecoderTables) currentHeaderTableSize() uint64 { return t.dynamicTable.currentSize }
