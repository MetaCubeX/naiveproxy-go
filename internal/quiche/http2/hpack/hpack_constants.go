// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/hpack_constants.{h,cc}.

package hpack

import "sync"

type HpackPrefix struct {
	Bits    uint8
	BitSize uint
}
type HpackHuffmanSymbol struct {
	Code   uint32
	Length uint8
	ID     uint16
}

type HpackStaticEntry struct{ Name, Value string }

const DefaultHeaderTableSizeSetting = 4096

var (
	StringLiteralIdentityEncoded  = HpackPrefix{0, 1}
	StringLiteralHuffmanEncoded   = HpackPrefix{1, 1}
	IndexedOpcode                 = HpackPrefix{0b1, 1}
	LiteralIncrementalIndexOpcode = HpackPrefix{0b01, 2}
	LiteralNoIndexOpcode          = HpackPrefix{0b0000, 4}
	HeaderTableSizeUpdateOpcode   = HpackPrefix{0b001, 3}
)

// The shared vectors are read-only. Code occupies the most significant bits.
func HpackHuffmanCodeVector() []HpackHuffmanSymbol { return hpackHuffmanCode[:] }
func HpackStaticTableVector() []HpackStaticEntry   { return hpackStaticTable[:] }

var sharedStaticTable HpackStaticTable
var initStaticTable sync.Once

func ObtainHpackStaticTable() *HpackStaticTable {
	initStaticTable.Do(func() {
		sharedStaticTable.Initialize(HpackStaticTableVector())
		if !sharedStaticTable.IsInitialized() {
			panic("empty HPACK static table")
		}
	})
	return &sharedStaticTable
}
