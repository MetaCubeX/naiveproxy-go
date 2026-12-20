// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/http2_hpack_constants.h in NaiveProxy v154.0.8037.49-5.

package hpack

const firstDynamicTableIndex = 62

type HpackEntryType uint8

const (
	IndexedHeader HpackEntryType = iota
	IndexedLiteralHeader
	UnindexedLiteralHeader
	NeverIndexedLiteralHeader
	DynamicTableSizeUpdate
)
