// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/decoder/hpack_entry_decoder_listener.h in NaiveProxy v154.0.8037.49-5.

package hpack

type HpackEntryDecoderListener interface {
	OnIndexedHeader(uint64)
	OnStartLiteralHeader(entryType HpackEntryType, maybeNameIndex uint64)
	OnNameStart(huffmanEncoded bool, length uint64)
	OnNameData([]byte)
	OnNameEnd()
	OnValueStart(huffmanEncoded bool, length uint64)
	OnValueData([]byte)
	OnValueEnd()
	OnDynamicTableSizeUpdate(uint64)
}
