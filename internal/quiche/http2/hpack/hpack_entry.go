// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/hpack_entry.{h,cc} in NaiveProxy v154.0.8037.49-5.

package hpack

const HpackEntrySizeOverhead = 32

type HpackLookupEntry struct{ Name, Value string }
type HpackEntry struct {
	name, value string
	addedIndex  uint64
}

func NewHpackEntry(name, value string, addedIndex uint64) HpackEntry {
	return HpackEntry{name, value, addedIndex}
}

func (e HpackEntry) Name() string       { return e.name }
func (e HpackEntry) Value() string      { return e.value }
func (e HpackEntry) AddedIndex() uint64 { return e.addedIndex }

func EntrySize(name, value string) uint64 {
	return uint64(len(name)) + uint64(len(value)) + HpackEntrySizeOverhead
}

func (e HpackEntry) Size() uint64 { return EntrySize(e.Name(), e.Value()) }

func (e HpackEntry) GetDebugString() string {
	return "{ name: \"" + e.name + "\", value: \"" + e.value + "\" }"
}
