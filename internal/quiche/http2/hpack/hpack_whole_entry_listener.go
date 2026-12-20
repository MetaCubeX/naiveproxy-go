// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/hpack/decoder/hpack_whole_entry_listener.{h,cc} in NaiveProxy v154.0.8037.49-5.

package hpack

type HpackWholeEntryListener interface {
	OnIndexedHeader(index uint64)
	OnNameIndexAndLiteralValue(entryType HpackEntryType, nameIndex uint64, valueBuffer *HpackDecoderStringBuffer)
	OnLiteralNameAndValue(entryType HpackEntryType, nameBuffer, valueBuffer *HpackDecoderStringBuffer)
	OnDynamicTableSizeUpdate(size uint64)
	OnHpackDecodeError(HpackDecodingError)
}

// ReportError replaces the listener for the rest of the current fragment.
type hpackWholeEntryNoOpListener struct{}

func (hpackWholeEntryNoOpListener) OnIndexedHeader(uint64) {}

func (hpackWholeEntryNoOpListener) OnNameIndexAndLiteralValue(HpackEntryType, uint64, *HpackDecoderStringBuffer) {
}

func (hpackWholeEntryNoOpListener) OnLiteralNameAndValue(HpackEntryType, *HpackDecoderStringBuffer, *HpackDecoderStringBuffer) {
}

func (hpackWholeEntryNoOpListener) OnDynamicTableSizeUpdate(uint64)       {}
func (hpackWholeEntryNoOpListener) OnHpackDecodeError(HpackDecodingError) {}
